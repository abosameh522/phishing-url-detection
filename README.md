# Phishing URL Detection v2

**Ahmed Sameh**

A leakage-resistant URL-only phishing detector. It canonicalizes equivalent inputs, splits by
registrable domain, trains a lexical + character-n-gram stack, and exposes one predictor through
FastAPI and Streamlit. It never resolves, crawls, or downloads a submitted URL. Every number below
is generated from `results/*.json` by `scripts/render_readme.py`.

## Why v2 exists

The v1 notebook looked strong in-distribution (its own test ROC-AUC 0.951)
but collapses under a domain-grouped, cross-source protocol: on the sealed PhreshPhish-test slice its
recall@1%FPR is 0.683 and it flags
20.4% of benign
Tranco homepages. v2 was rebuilt to avoid those collection artifacts.

## Measured results

| slice | model | rows | recall@1%FPR | ROC-AUC | AP |
|---|---|---:|---:|---:|---:|
| eval_sealed | v1 (refit on same pool) | 263,221 | 0.683 | 0.960 | 0.966 |
| holdout | v1 (refit on same pool) | 154,963 | 0.544 | 0.940 | 0.938 |
| eval_tranco | v1 (refit on same pool) | 2,766 | n/a | n/a | 0.000 |
| validation | v1 (refit on same pool) | 135,148 | 0.637 | 0.967 | 0.964 |
| eval_sealed | **v2** | 116,964 | 0.921 | 0.985 | 0.992 |
| eval_fresh | **v2** | 766,347 | n/a | n/a | n/a |
| holdout (final) | **v2** | 109,545 | 0.559 | 0.951 | 0.954 |

| holdout (touched once) | 1% FPR | 0.559 | 0.010 | — | 0.951 |
| holdout (touched once) | 5% FPR | 0.767 | 0.050 | — | 0.951 |
| holdout (touched once) | AP | — | — | — | 0.954 |


## Held-out evaluation (final)

109545 holdout URLs grouped by registrable domain — touched exactly once.
Hard sanity fixtures: overall accuracy **0.825** (legitimate 0.958 / phishing 0.591 at the balanced threshold).

## CV model comparison (train_dev, StratifiedGroupKFold 5 seeds × domains, seed 42)

| model family | ROC-AUC | AP | recall@1%FPR | recall@5%FPR |
|---|---:|---:|---:|---:|
| lgbm_60feat | 0.891 | 0.908 | 0.447 | 0.610 |
| hgb_60feat | 0.887 | 0.904 | 0.429 | 0.594 |
| tfidf_multiview_linear | 0.933 | 0.941 | 0.500 | 0.713 |
| avg_blend_equal | 0.932 | 0.941 | 0.523 | 0.714 |
| calibrated_stack_meta | 0.945 | 0.951 | 0.551 | 0.748 |


## Cross-source recall (threshold from other families' benign OOF scores)

| source family (in train_dev) | phishing rows | recall@1%FPR | recall@0.1%FPR |
|---|---:|---:|---:|
| mendeley_academic | 214,142 | 0.498 | 0.265 |
| phreshphish | 7,906 | 0.681 | 0.507 |
| tranco | 0 | n/a | n/a |


## Calibration and thresholds

Platt risk-score mapping fit on calibration half A; thresholds chosen on half B: `strict` = 0.9919, `balanced` = 0.9225, `sensitive` = 0.7451. Scores are calibrated to this corpus mix, not real-world prevalence, and are not deployment probabilities.

## Gates

**PASSED**

## Run locally

```bash
uv sync
make gates
uv run uvicorn phishing_url_detection.api:app --reload --port 8000
uv run streamlit run app/streamlit_app.py
```

```bash
curl -X POST http://127.0.0.1:8000/predict -H 'content-type: application/json' -d '{"url":"https://www.google.com/","mode":"balanced"}'
```

The API returns a calibrated lexical risk score (not a real-world probability), class, threshold, canonical URL, reasons, and model version.
`strict` / `balanced` / `sensitive` select the stored thresholds.

## Data and protocol

Unified corpus: **1,609,978** URLs<a name=corpus> (405,159 benign /
1,204,819 phishing) across 732,188 registrable domains.
Split roles by domain hash: eval_fresh 766,347, train_dev 433,463, eval_sealed 116,964, holdout 109,545, validation 97,014, calibration 83,854, eval_tranco 2,791.
Preprocessors are fit on train roles only; zero train/eval domain overlap is asserted in G4.
See `data/DATA_CARD.md` and `data/PROVENANCE.md` (rendered from `data/processed/manifest.json`).

## Limitations and ethics

Lexical-only: no page content, DNS, WHOIS, reputation, or liveness. New-domain drift,
hosted-platform ambiguity, and adversarial obfuscation can reduce recall. No URL string is ever
requested or resolved. Use for anti-phishing research and defensive triage only.
