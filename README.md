# Privacy Beyond the First Party Policy

**Detecting Inconsistencies Across First- and Third-Party Privacy Policies**

Soufiane Essahli, Nouha Laamech, Imane Fouad, Cristiana Santos and Anas Motii

*Proceedings on Privacy Enhancing Technologies* · 2027, Issue 2 · Paper 263

[Artifact appendix](ARTIFACT-APPENDIX.md) · [Data dictionary](data/README.md) · [Results by paper section](PAPER_NUMBERS.md) · [Citation](CITATION.cff)

We compared what websites say about personal data with what the third parties they contact say about the same data. Of 5,910 policy pairs that we could compare, 2,438 (41.3%) contained at least one confirmed mismatch.

This repository contains the code, prompts and derived records behind that analysis. You can regenerate the figures, check the reported numbers and try the four detection patterns on invented policies. The default workflow runs locally without a GPU, API credentials or a web crawl.

## Reproduce the results

On Linux with Python 3.12, run the following commands. The first two lines are unnecessary if you already downloaded and unpacked the project.

```bash
git clone https://github.com/clockwork72/Privacy-Beyond-the-First-Party-Policy.git
cd Privacy-Beyond-the-First-Party-Policy
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r code/requirements-lock.txt
python code/scripts/verify.py --notebooks
```

Allow a few minutes for installation. Verification usually takes less than a minute. Omit `--notebooks` to skip Jupyter. The command stops if a file fails its integrity check, a reported value differs or a test fails.

Expect **196/196 values match (99 computed, 97 anchored)**. The checker computes 99 values from individual records. The other 97 use archived summaries, including model scores and timing measurements. [The results table](PAPER_NUMBERS.md) identifies the source of each value.

## Explore the analysis

| Question | Notebook | Paper |
|---|---|---|
| Which websites and third parties publish a usable policy? | [Policy availability](notebooks/RQ1.ipynb) | §6.1.1 |
| How often does the website name the recipient? | [Recipient disclosure](notebooks/RQ2.ipynb) | §6.1.2 |
| Where do the two policies disagree? | [Cross-policy mismatches](notebooks/RQ3.ipynb) | §6.2 |

The workflow writes executed notebooks to `out/notebooks/`, Figures 3 and 4 to `out/figures/`, and the counts and plotting data to `out/numbers_archived.json`. The [threshold experiment](code/scripts/thresholds.py) writes candidate counts for 20 settings on the invented policies to `out/thresholds.csv`. The full run log is in `out/verification.log`.

## What you can verify

The [candidate records](data/README.md) contain 31,098 comparisons and the original verifier decisions. The analysis recomputes counts from those decisions, including the 5,740 confirmed mismatches. It keeps the later classification of mismatch types separate.

We excluded the original policy texts, quoted passages and raw model replies. The [offline demonstration](code/scripts/synthetic_demo.py) uses 40 invented policies and 820 annotated clauses to build graphs and run the four patterns. The [inference guide](code/llm_serving/README.md) explains how to try a local model. See the [limitations](ARTIFACT-APPENDIX.md#limitations) before comparing new runs with the paper.

## Terms of use

The [MIT license](LICENSE) covers our code and documentation. The [research-use statement](RESEARCH-USE-DATA-STATEMENT.md) covers the data. Third-party components retain their original licenses. The bundled [Public Suffix List](code/scraper/scraper_v2/data/public_suffix_list.dat) retains its [MPL 2.0](https://www.mozilla.org/MPL/2.0/) notice.
