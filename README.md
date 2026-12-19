# Leakage-Resistant Phishing URL Detection

[![CI](https://github.com/abosameh522/phishing-url-detection/actions/workflows/ci.yml/badge.svg)](https://github.com/abosameh522/phishing-url-detection/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A production-grade, leakage-resistant **URL-only phishing classifier** trained and evaluated across **1,609,978 real public URLs** (`732,188` registrable domains) with **zero train/eval domain overlap**. It canonicalizes equivalent inputs, extracts **60 lexical, brand-impersonation, and out-of-fold TLD risk features** alongside **boundary-tagged multi-view character & token TF-IDF**, stacks **weighted SGD + LightGBM + HistGradientBoosting** via a **Platt-calibrated meta-learner**, and serves real-time & batch predictions with **TreeSHAP + n-gram attributions** over **FastAPI** and **Streamlit**.

It never resolves DNS, crawls pages, or downloads submitted URLs. Every metric below is rendered directly from `results/*.json` and `data/processed/manifest.json` via [`scripts/render_readme.py`](scripts/render_readme.py).

---

## Why Domain-Disjoint Rebuilding Matters

The original v1 notebook looked strong on a random in-distribution split (own-test ROC-AUC `0.951`), but collapsed under a domain-grouped, cross-source evaluation protocol: on the sealed cross-source slice its Recall@1%FPR dropped to `0.683` and it falsely flagged **`20.4%` of benign Tranco top-10k homepages** due to `www.` / scheme surface-cue artifacts and brand-substring collisions.

The rebuilt **v4 Calibrated Stacking Pipeline** eliminates those failure modes:
- **Brand-Aware Structural Features (`60` features):** Distinguishes `brand_is_exact_reg_domain` (e.g., genuine `microsoft.com`, `netflix.com`, `linkedin.com`, `docs.google.com`) from `brand_in_subdomain`, `brand_in_domain_not_exact` (combo-squatting/typosquatting), and `brand_in_path_not_reg_domain`, plus component entropies, PaaS/free-host/dynamic-DNS flags, `is_shortener` on full registrable domains, and strict out-of-fold `TLDRiskEncoder` (`tld_oof_risk`, `tld_log_freq`).
- **Per-Fold Multi-View TF-IDF + GBDT Stacking:** Boundary-tagged host char (2–5), path/query char (3–5), and URL token (1–2) TF-IDF fit strictly inside `StratifiedGroupKFold` folds with surface-cue sample weights, stacked with `LightGBM` and `HistGradientBoosting` via a `LogisticRegression` meta-learner on clipped logits + brand/structural interactions.
- **Split-Half Platt Calibration & Dual Explainability:** Calibrates risk scores on `calibration` half A, selects `strict` / `balanced` / `sensitive` thresholds on half B, and explains predictions using both linear n-gram contributions and LightGBM `TreeSHAP` (`pred_contrib=True`) drivers.

---

## System Architecture

```mermaid
flowchart LR
    A["Raw URL Input"] --> B["Canonicalizer<br/>(Scheme, Host, Defang, Ports)"]
    B --> C1["60 Lexical, Brand &<br/>OOF TLD Risk Features"]
    B --> C2["Boundary-Tagged Multi-View TF-IDF<br/>(Host Char 2-5 · Path Char 3-5 · Tokens)"]
    C2 --> D1["Weighted Linear SGD"]
    C1 --> D2["LightGBM Classifier"]
    C1 --> D3["HistGradientBoosting"]
    D1 & D2 & D3 --> E["Logistic Meta-Learner<br/>+ Brand/Logit Interactions"]
    E --> F["Platt Calibration (Half A)<br/>& Thresholds (Half B)"]
    D1 & D2 --> G["n-gram + TreeSHAP<br/>Reason Attributions"]
    F & G --> H["FastAPI (/predict, /predict/batch)<br/>& Streamlit Triage UI"]
```

---

## Measured Evaluation Results

### 1. Domain-Disjoint Two-Class Benchmarks (`v1` vs `Calibrated Stack v4`)

| Evaluation Slice | Model | URLs | Recall@1%FPR | Recall@5%FPR | ROC-AUC | Average Precision |
|---|---|---:|---:|---:|---:|---:|
| `eval_sealed` | v1 baseline (refit on same pool) | 263,221 | 0.6831 | — | 0.9601 | 0.9662 |
| `holdout` | v1 baseline (refit on same pool) | 154,963 | 0.5436 | — | 0.9402 | 0.9380 |
| `validation` | v1 baseline (refit on same pool) | 135,148 | 0.6370 | — | 0.9671 | 0.9639 |
| `eval_sealed` (cross-source) | **Calibrated Stack (v4)** | **116,964** | **0.9215** | **0.9544** | **0.9851** | **0.9922** |
| `holdout` (touched once) | **Calibrated Stack (v4)** | **109,545** | **0.5586** | **0.7672** | **0.9507** | **0.9540** |

### 2. External Single-Class Benchmarks (Tranco Benign FPR & 766k Active Phishing Feeds)

| External Single-Class Slice | Model | URLs | Domains | Measured Rate @ `balanced` |
|---|---|---:|---:|---:|
| `eval_tranco` (benign top-10k partition B) | v1 baseline | 2,766 | — | 20.35% benign FPR |
| `eval_tranco` (benign top-10k partition B) | **Calibrated Stack (v4)** | **2,791** | **2,791** | **0.75% benign FPR** |
| `eval_fresh` (active phishing feeds pooled) | **Calibrated Stack (v4)** | **766,347** | **322,444** | **64.40% flagged** |
| ↳ `OpenPhish` | Calibrated Stack (v4) | 293 | 223 | 70.65% flagged |
| ↳ `Phishing.Database` | Calibrated Stack (v4) | 766,054 | 322,235 | 64.40% flagged |

### 3. Final Sealed Holdout Operating Points (`109,545` URLs — Touched Exactly Once)

| Operating Mode | Threshold | Holdout TPR (Recall) | Holdout FPR | Precision @ 50% Prevalence |
|---|---:|---:|---:|---:|
| `strict` | `0.9919` | 36.77% | 0.09% | 99.75% |
| `balanced` | `0.9225` | 61.60% | 1.60% | 97.48% |
| `sensitive` | `0.7451` | 76.95% | 5.07% | 93.82% |

- **Hard Sanity Suite (`302` non-trivial pathed benign & keyword-free phishing URLs):** overall accuracy **87.1%** (legitimate **96.4%** / keyword-free phishing **70.9%** at `balanced`).

---

## 5-Fold Domain-Grouped Cross-Validation (`train_dev`, `n = 433,463`)

| Model Family (5-Fold Domain-Grouped CV) | ROC-AUC | AP | Recall@1%FPR | Recall@5%FPR |
|---|---:|---:|---:|---:|
| `lgbm_60feat` | 0.8909 | 0.9080 | 0.4469 | 0.6103 |
| `hgb_60feat` | 0.8866 | 0.9039 | 0.4288 | 0.5940 |
| `tfidf_multiview_linear` | 0.9334 | 0.9409 | 0.5003 | 0.7132 |
| `avg_blend_equal` | 0.9318 | 0.9411 | 0.5228 | 0.7142 |
| **`calibrated_stack_meta`** | 0.9446 | 0.9512 | 0.5513 | 0.7483 |

### Cross-Source Out-of-Fold Recall (Threshold Set on Other Families' Benign OOF Scores)

| Source Family (in `train_dev`) | Phishing Rows | Recall@1%FPR | Recall@0.1%FPR |
|---|---:|---:|---:|
| `mendeley_academic` | 214,142 | 0.4984 | 0.2651 |
| `phreshphish` | 7,906 | 0.6811 | 0.5066 |

---

## Calibration, Diagnostics & Quality Gates

Platt risk-score mapping is fit on `calibration` half A and operating thresholds are selected on half B: `strict` = `0.9919`, `balanced` = `0.9225`, `sensitive` = `0.7451` (`10`-bin quantile ECE = **`0.0118`**, Brier = **`0.0890`**). Scores are calibrated to this corpus mix rather than real-world prevalence and are reported as **lexical risk scores**, not deployment probabilities.

![Calibration and Score Diagnostics](results/calibration_diagnostics.png)

### Automated Verification Gates: **ALL PASSED (`results/gates.json`: `all_passed = true`)**

| Gate | Contract | Measured Result | Status |
|---|---|---|---|
| **G1** | Easy sanity fixture accuracy (`balanced`) | Legit **100.0%** / Phishing **100.0%** | PASS |
| **G2** | Canonicalization equivalence invariants | `8` URL variants → `1` canonical form | PASS |
| **G3** | Tranco benign FPR ≤ 2% & sealed R@1%FPR > v1 | Tranco FPR **0.75%**; Sealed R@1%FPR **0.9215** vs `0.6831` | PASS |
| **G4** | Zero train/eval registrable-domain overlap | `0` overlapping domains | PASS |
| **G5** | Reproducible metrics & single-touch holdout | JSON artifacts + `0/60` serve/eval parity (`Δ ≤ 1e-6`) | PASS |
| **G6** | Frozen live probe legit accuracy ≥ 95% | **100.0%** (`0` misses across 80 brand & platform URLs) | PASS |
| **S** | Surface-cue audit AUC in `[0.45, 0.60]` | `0.5044` (`in_band = True`) | PASS |

---

## Quickstart & API Serving

### Local Setup & Verification (`uv`)

```bash
# 1. Install locked environment
uv sync

# 2. Run automated quality gates, linter, and 20-test suite
make gates
uv run ruff check src tests
uv run pytest -v

# 3. Start FastAPI service (port 8000) or Streamlit triage app
uv run uvicorn phishing_url_detection.api:app --host 0.0.0.0 --port 8000
uv run streamlit run app/streamlit_app.py
```

### Real-Time Single & Batch Inference

```bash
# Single URL prediction
curl -X POST http://127.0.0.1:8000/predict \
  -H "Content-Type: application/json" \
  -d '{"url": "https://www.microsoft.com/en-us/microsoft-365", "mode": "balanced"}'

# Batch prediction (up to 256 URLs per request)
curl -X POST http://127.0.0.1:8000/predict/batch \
  -H "Content-Type: application/json" \
  -d '{"urls": ["https://docs.google.com/", "http://paypal-login-verify-account.tk/signin"], "mode": "balanced"}'
```

### Docker Deployment

```bash
docker build -t phishing-url-detector .
docker run -p 8000:8000 phishing-url-detector
```

---

## Corpus Provenance & Protocol

- **Unified Corpus:** **1,609,978** unique canonical URLs (`405,159` benign / `1,204,819` phishing) across **732,188** registrable domains (MURL, PhishBD_2026, LegitPhish, PhreshPhish train/test, Tranco JZPGY top-10k hash-partitioned A/B, OpenPhish, and Phishing.Database).
- **Domain-Hash Split Roles:** `eval_fresh` 766,347, `train_dev` 433,463, `eval_sealed` 116,964, `holdout` 109,545, `validation` 97,014, `calibration` 83,854, `eval_tranco` 2,791.
- **Leakage Controls:** Every preprocessor, TF-IDF vocabulary, and `TLDRiskEncoder` is fit strictly on training folds; conflicting cross-source duplicate URLs are dropped; `0` train/eval registrable-domain overlap is enforced in `G4`; `0/60` serve/eval parity (`Δ ≤ 1e-6`) is enforced in [`scripts/serve_eval_parity.py`](scripts/serve_eval_parity.py).
- Detailed provenance and audits: [`data/DATA_CARD.md`](data/DATA_CARD.md), [`data/PROVENANCE.md`](data/PROVENANCE.md), [`data/ARTIFACT_AUDIT.md`](data/ARTIFACT_AUDIT.md), [`docs/METHODOLOGY.md`](docs/METHODOLOGY.md), [`docs/LIMITS.md`](docs/LIMITS.md), and [`docs/DECISIONS.md`](docs/DECISIONS.md).

## Limitations & Ethics

Lexical-only triage: the detector does not inspect page HTML, DNS records, WHOIS age, TLS certificates, or live host reputation. Compromised legitimate domains, novel benign SaaS subdomains, and adversarial URL obfuscation remain fundamental lexical boundaries. No submitted URL string is ever requested or resolved. Intended strictly for defensive security triage and anti-phishing research.
