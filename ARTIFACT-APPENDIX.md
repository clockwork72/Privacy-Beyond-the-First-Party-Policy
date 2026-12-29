# Artifact Appendix

Paper title: **Privacy Beyond the First Party Policy: Detecting Inconsistencies Across First- and Third-Party Privacy Policies**

Requested badges

- [x] Available
- [x] Functional
- [ ] Reproduced

## Description

Soufiane Essahli, Nouha Laamech, Imane Fouad, Cristiana Santos and Anas Motii. PoPETs 2027, Issue 2, paper 263.

This artifact connects the paper's tables and figures to saved measurement records. It includes the crawler and analysis code, inference prompts, synthetic policy pairs, anonymized answer categories, and scripts for checking the results. A CPU demonstration replaces inference with stored statements for the graph experiments and fixed model responses in the interface tests.

### Security/Privacy Issues and Ethical Concerns

The review path reads local files and runs Python. Jupyter runs kernels locally. Run in an isolated environment under a regular account. No website requests, browser sessions, credentials, private accounts or public services are needed during verification. The notebooks execute project code. Use a trusted release.

The data identify public websites and services. We omit real policy texts, raw responses, human comments and browser records. Analyst decisions concern policy disclosures. They are unsuitable for automatic compliance judgments. Optional inference sends input to the configured endpoint. Use invented data and a local server. See the [data terms](RESEARCH-USE-DATA-STATEMENT.md).

## Basic Requirements

### Hardware Requirements

A laptop CPU suffices. Allow 4 GB of RAM and 1 GB of free disk space. No CUDA device is required for the review experiments.

### Software Requirements

Tested on x86-64 Arch Linux (rolling release), Python 3.12.13. Use Bash, Python 3.12 with venv and pip, and the pinned [packages](code/requirements-lock.txt). The figures use Matplotlib's non-interactive backend. The dataset is in the release. No model is required. Optional model experiments have [separate instructions](code/llm_serving/README.md).

### Estimated Time and Storage Consumption

Allow 5–10 minutes for installation, depending on network speed. After installation, allow one minute for all CPU experiments and three notebooks. The environment uses about 310 MB on the test machine. The extracted data use about 21 MB. Allow extra space for caches and figures.

## Environment

### Accessibility

[Project repository](https://github.com/clockwork72/Privacy-Beyond-the-First-Party-Policy). Use the release containing this file and the matching data manifest. The release archive contains all inputs needed for the CPU review.

### Set Up the Environment

From the root of a new checkout or extracted archive, run

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r code/requirements-lock.txt
```

### Testing the Environment

```bash
python code/scripts/extract_data.py
python code/scripts/run_pipeline.py eval --output out/regression.json
```

Expect 60 files to pass the manifest check and a final true value for `passed`. Live extraction is skipped. The fixture uses invented clauses.

## Artifact Evaluation

### Main Results and Claims

1. Section 6.1 reports 65,857 recipient observations, 24.6% individually named. Of 23,692 observed policy pairs, 70.7% lacked a validated third-party policy. Recipient observations and policy pairs have different denominators.
2. Section 6.2 reports 5,740 confirmed mismatches among 31,098 candidates. At least one occurs in 2,438 of 5,910 compared pairs (41.3%). Figures 3 and 4 give the object and category breakdowns.
3. Section 5 and Appendices C–D report the highest adjusted extraction F1 of 0.913 for one-pass Gemma 4 31B. On 20 constructed pairs the pipeline finds 176 of 189 mismatches, with two false flags. The human reviewer confirmed 116 of 120 sampled results.

### Experiments

Run all experiments with `python code/scripts/verify.py --notebooks`. The following commands isolate individual steps after setup. They use one CPU process and require no interaction. A nonzero exit indicates a failed check.

#### Experiment 1 — Measurement and evaluation tables

```bash
python code/scripts/compute_numbers.py
python code/scripts/check_numbers.py
```

Allow 10 seconds. Look for 196 matches, broken down in [PAPER_NUMBERS.md](PAPER_NUMBERS.md). The script calculates the pattern, direction, action and category counts from individual records. Recipient percentages, Table 4, model performance and timing use saved aggregates. The two coverage counts for the longest inputs document how Table 2 was computed. The [data dictionary](data/README.md) explains the evidence for each table.

#### Experiment 2 — Figures and notebooks

```bash
python code/scripts/make_figures.py
python -m nbconvert --to notebook --execute --output-dir out/notebooks notebooks/RQ*.ipynb
```

Allow 30 seconds after experiment 1. Open both PDFs in `out/figures` and the three executed notebooks under `out/notebooks`. The object chart should show 3,710 mismatches involving personal data. In the category heatmap, the News & Media and Analytics cell is 57.7%. Font rendering may vary.

#### Experiment 3 — Synthetic pipeline and interfaces

```bash
python code/prompts/unified_prompts.py
python code/scripts/synthetic_demo.py
python -m unittest discover -s tests -v
```

Allow 10 seconds after extracting the data. The program checks the domain resolver, segments the 40 invented policies, builds graphs from the supplied statements, checks data-type alignment and runs all four cross-policy patterns. Expect 20 pairs and 820 clauses. Before verification the four pattern counts are 161, 35, 23 and 63. These counts describe this fixture. Table 2 used model-extracted statements and a separate evaluation configuration. The four tests check rejection of corrupted data, the verifier interface, direct-model retries and missing-pair sensitivity.

#### Experiment 4 — Pattern thresholds (§4.4.1)

```bash
python code/scripts/thresholds.py
```

Allow 10 seconds after extracting the data. Open `out/thresholds.csv` to compare 20 settings on the same 20 synthetic pairs. Each row changes one parameter, leaving the others at their defaults. The four pattern columns count candidates before verification. The default total is 282. Increasing the retention ratio from 2 to 3 reduces retention candidates from 63 to 48. Reducing the consent gap from 4 to 3 increases condition candidates from 23 to 31.

The parameter names in the source predate the paper's numbering. The output columns follow the paper. This experiment demonstrates sensitivity on invented examples. It cannot recover the original threshold selection process or measure accuracy on the web corpus.

## Limitations

- Repeating the original crawl would sample a changing web. The package starts from frozen observations and verdicts. Real policies, third-party quotations, model weights and original live inference are outside this CPU reproduction. We request Available and Functional for this scope.
- For Table 2, the longest Qwen3-VL-32B bin has six completed pairs out of eight. The reported drop in F1 is 0.10 using those six. Including the two missing pairs as misses gives 0.16. GPT-OSS-20B exhausted the output budget in 18 of 24 longest-bin requests. The long-pair precision measure covers inserted material.
- In the 30 unlabelled pairs, verification reduces distinct flags from 81 to 52. This comparison measures filtering only. The model-generated extraction reference has 141 statements across 100 clauses. The 120 human decisions address a different task.
- The second classification assigns one of the two mismatch types to 967 of the 5,740 original results. Section 6.2 keeps the original verdicts. Table 4 uses the retention-specific axis for retention and the general axis for consent and sharing.
- The optional live model paths are separate from the CPU review. Variations in serving, model versions and prompts can change the results. The release includes no API credits.

## Notes on Reusability

To investigate new categories, start with the candidate IDs and the complete compared-pair denominator. Keep zero-mismatch pairs. To test another model, use the invented policies and the item key under `data/raw/synthetic`. Save changes outside the verified data directory.
