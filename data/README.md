# Data dictionary

Run `python code/scripts/extract_data.py` from the project root. The program checks the contents of `dataset.tar.gz` against `MANIFEST.sha256.json` before writing `data/raw`. Filenames below are relative to that directory. JSON and CSV use UTF-8. Each line of a JSONL file is one record.

## Website measurement and Section 6

| File | Unit and interpretation |
|---|---|
| `availability_gradient.json` and `corpus_summary.json` | Archived crawl totals for Section 6.1 and Ethics. A document count can exceed the number of websites. |
| `recipients.json` | Counts from the English-policy cohort, by named, category only or absent. Each observation is a distinct third-party host per site. Site-level resampling is unavailable. |
| `cohort_pair_ledger.csv` and `cohort_reconciliation.json` | One row per observed policy pair and the saved counts by mutually exclusive status. Only ready pairs enter Section 6.2. |
| `pairs.jsonl` | All 5,910 compared pairs, including zero-candidate pairs. Join by pair_id. Includes site, vendor domain, IDs, hashes of recorded inputs and result sizes. |
| `semantic_candidates.csv` | 31,098 candidate records. The original archived_verdict value inconsistent means a confirmed mismatch. The relation field contains the later Gemma classification. The two statement IDs, actions and normalized data objects support Figures 3–4 and Tables 3 and 5. |
| `candidate_directions.csv` | Join on pair_id and inconsistency_id. Direction indicates the more protective party or an undetermined result. P1 through P4 denote modality, purpose exclusivity, condition and retention. |
| `category_metadata.json` | Category per website and list of categories per vendor domain. A service can contribute to multiple cells. Cells with fewer than ten pairs are excluded from the reported rates. |
| `silence_counts.json` | Saved Table 4 counts. A case is a pair, data type, practice and stating party. P4 is the retention axis. G denotes the general axis. |

## Evaluation

- `benchmark_table.json` contains Table 2a–b metrics for the 20 invented pairs. A1 denotes the full pipeline, A4 extraction and patterns, A6a the alternative extractor, A7 direct models and A8 alternative verifiers.
- `longpolicy_table.json` contains recall and precision for inserted material by length bin and overall. B1 contains pairs under 3,000 words and B4 at least 12,000. The denominators are stored in n and the numerators in k.
- `stage11/*/scores.json` contains per-pair scoring counts and request status for two additional direct models. Each pair has three run slots. Precision uses TP divided by TP plus consistent, cross and fabricated flags. Recall uses mism_found divided by n_mism. The checker reports sensitivity to missing runs. The original prompts, real policies and generated answers are excluded from these score files.
- `extraction_scores.json` contains the 13 Table 7 configurations. Use adjusted.f1, miss as a fraction, and latency_mean_s in seconds. The p1106 suffix identifies the November 6 extraction prompt. `provenance.json` records source hashes for the evaluation tables and recipient counts. These identify internal inputs before selecting fields for release.
- `verifier.json` records the filtering comparison on 30 unlabelled pairs. `validation.json` contains only the later classification and answer for each of 120 reviewed mismatches. No identifying comments are included.
- `synthetic/` contains 20 pairs of invented documents, clauses and their structured statements, and an item key. A pair has one fp file and one tp file. Join items to clauses by fp_clause_id or tp_clause_id. Types 1 and 2 denote direct contradiction and disclosure asymmetry. The key preserves the original design labels. Nine items marked consistent with subtype vendor_stricter count as mismatches under the final two-direction rule. The other 71 counterparts are controls. Scoped refusals count as mismatches only inside their scope. Silence is a control.
