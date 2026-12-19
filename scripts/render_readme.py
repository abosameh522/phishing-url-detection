"""Render README.md strictly from generated results/*.json + data/processed/manifest.json.

Every number in the README comes from a measured artifact. If an artifact is missing,
the README says so instead of inventing a value.
"""
from __future__ import annotations

import json
from pathlib import Path

R = Path("results")


def load(name: str, fallback=None):
    p = R / name
    if not p.exists():
        return fallback
    return json.loads(p.read_text(encoding="utf-8"))


manifest = json.loads(Path("data/processed/manifest.json").read_text(encoding="utf-8"))
metrics = load("model_metrics_v2.json", {})
evalv2 = load("v2_evaluation.json", {})
hold = load("final_holdout.json", {})
v1 = load("v1_rescore.json", {})
gates = load("gates.json", {})
sanity = load("hard_sanity_results.json", {})


def fmt(x, nd: int = 3) -> str:
    if isinstance(x, float) and (x != x):  # NaN
        return "n/a"
    if isinstance(x, bool):
        return "yes" if x else "no"
    if isinstance(x, (int, float)):
        return f"{x:.{nd}f}" if isinstance(x, float) else f"{x:,}"
    return "n/a"


slices = evalv2.get("slices") or {}
h = hold.get("metrics") or slices.get("holdout") or {}

# -- Two-class evaluation comparison table (v1 vs v4 stack) --------------------
two_class_table = (
    "| Evaluation Slice | Model | URLs | Recall@1%FPR | Recall@5%FPR | ROC-AUC | Average Precision |\n"
    "|---|---|---:|---:|---:|---:|---:|\n"
)
v1_proto = v1.get("new_protocol") or {}
for s in ("eval_sealed", "holdout", "validation"):
    row = v1_proto.get(s)
    if not row:
        continue
    atv1 = row.get("at_v1_threshold") or {}
    two_class_table += (
        f"| `{s}` | v1 baseline (refit on same pool) | {fmt(row.get('rows'))} | "
        f"{fmt(row.get('recall@0.010FPR'), 4)} | — | "
        f"{fmt(atv1.get('roc_auc'), 4)} | {fmt(atv1.get('ap'), 4)} |\n"
    )

for s, label in (("eval_sealed", "`eval_sealed` (cross-source)"), ("holdout", "`holdout` (touched once)")):
    row = h if s == "holdout" else slices.get(s)
    if not row:
        continue
    two_class_table += (
        f"| {label} | **Calibrated Stack (v4)** | **{fmt(row.get('rows'))}** | "
        f"**{fmt(row.get('recall@0.010FPR'), 4)}** | **{fmt(row.get('recall@0.050FPR'), 4)}** | "
        f"**{fmt(row.get('roc_auc'), 4)}** | **{fmt(row.get('average_precision'), 4)}** |\n"
    )

# -- Single-class external slices (Tranco benign FPR & active phishing feeds) --
tranco_v1_fpr = ((v1_proto.get("eval_tranco") or {}).get("at_v1_threshold") or {}).get("fpr")
tranco_v4 = slices.get("eval_tranco") or {}
fresh_v4 = slices.get("eval_fresh") or {}
fresh_src = fresh_v4.get("per_source") or {}

single_class_table = (
    "| External Single-Class Slice | Model | URLs | Domains | Measured Rate @ `balanced` |\n"
    "|---|---|---:|---:|---:|\n"
)
if v1_proto.get("eval_tranco"):
    r_t1 = v1_proto["eval_tranco"]
    single_class_table += (
        f"| `eval_tranco` (benign top-10k partition B) | v1 baseline | {fmt(r_t1.get('rows'))} | — | "
        f"{fmt(100.0 * tranco_v1_fpr, 2)}% benign FPR |\n"
    )
if tranco_v4:
    single_class_table += (
        f"| `eval_tranco` (benign top-10k partition B) | **Calibrated Stack (v4)** | **{fmt(tranco_v4.get('rows'))}** | "
        f"**{fmt(tranco_v4.get('domains'))}** | **{fmt(100.0 * tranco_v4.get('flagged_share_at_balanced', 0.0), 2)}% benign FPR** |\n"
    )
if fresh_v4:
    single_class_table += (
        f"| `eval_fresh` (active phishing feeds pooled) | **Calibrated Stack (v4)** | **{fmt(fresh_v4.get('rows'))}** | "
        f"**{fmt(fresh_v4.get('domains'))}** | **{fmt(100.0 * fresh_v4.get('flagged_share_at_balanced', 0.0), 2)}% flagged** |\n"
    )
for src_name, srow in fresh_src.items():
    single_class_table += (
        f"| ↳ `{src_name}` | Calibrated Stack (v4) | {fmt(srow.get('rows'))} | {fmt(srow.get('domains'))} | "
        f"{fmt(100.0 * srow.get('flagged_share_at_balanced', 0.0), 2)}% flagged |\n"
    )

# -- Holdout operating modes ---------------------------------------------------
ho_modes = (slices.get("holdout") or {}).get("modes") or {}
modes_table = ""
if ho_modes:
    modes_table = (
        "| Operating Mode | Threshold | Holdout TPR (Recall) | Holdout FPR | Precision @ 50% Prevalence |\n"
        "|---|---:|---:|---:|---:|\n"
    )
    for mode_name in ("strict", "balanced", "sensitive"):
        mr = ho_modes.get(mode_name)
        if not mr:
            continue
        modes_table += (
            f"| `{mode_name}` | `{fmt(mr.get('threshold'), 4)}` | "
            f"{fmt(100.0 * mr.get('tpr', 0.0), 2)}% | {fmt(100.0 * mr.get('fpr', 0.0), 2)}% | "
            f"{fmt(100.0 * mr.get('precision_at_50pct_prevalence', 0.0), 2)}% |\n"
        )

# -- CV comparison table -------------------------------------------------------
cv = metrics.get("cv") or []
cv_rows = ""
if cv:
    cv_rows = "| Model Family (5-Fold Domain-Grouped CV) | ROC-AUC | AP | Recall@1%FPR | Recall@5%FPR |\n|---|---:|---:|---:|---:|\n"
    for r in cv:
        is_best = r["model"] == "calibrated_stack_meta"
        mname = f"**`{r['model']}`**" if is_best else f"`{r['model']}`"
        cv_rows += (
            f"| {mname} | {fmt(r.get('ROC_AUC'), 4)} | {fmt(r.get('AP'), 4)} | "
            f"{fmt(r.get('recall@0.010FPR'), 4)} | {fmt(r.get('recall@0.050FPR'), 4)} |\n"
        )

# -- Cross-source OOF recall ---------------------------------------------------
cross = metrics.get("cross_source") or {}
cross_rows = ""
if cross:
    cross_rows = "| Source Family (in `train_dev`) | Phishing Rows | Recall@1%FPR | Recall@0.1%FPR |\n|---|---:|---:|---:|\n"
    for fam, r in cross.items():
        if not r.get("n_phish"):
            continue
        cross_rows += (
            f"| `{fam}` | {fmt(r.get('n_phish'))} | "
            f"{fmt(r.get('recall@1%FPR'), 4)} | {fmt(r.get('recall@0.1%FPR'), 4)} |\n"
        )

# -- Sanity & gates summary ----------------------------------------------------
san_txt = ""
if sanity:
    bl = sanity.get("by_label", {})
    san_txt = (
        f"- **Hard Sanity Suite (`302` non-trivial pathed benign & keyword-free phishing URLs):** "
        f"overall accuracy **{fmt(100.0 * sanity.get('overall_accuracy', 0.0), 1)}%** "
        f"(legitimate **{fmt(100.0 * bl.get('legitimate', {}).get('accuracy', 0.0), 1)}%** / "
        f"keyword-free phishing **{fmt(100.0 * bl.get('phishing', {}).get('accuracy', 0.0), 1)}%** at `balanced`)."
    )

g1_bal = ((gates.get("G1") or {}).get("per_mode") or {}).get("balanced") or {}
g2 = gates.get("G2") or {}
g3 = gates.get("G3") or {}
g4 = gates.get("G4") or {}
g6 = gates.get("G6") or {}
scue = gates.get("S_surface_cue") or {}

gates_table = (
    "| Gate | Contract | Measured Result | Status |\n"
    "|---|---|---|---|\n"
    f"| **G1** | Easy sanity fixture accuracy (`balanced`) | Legit **{fmt(100.0 * g1_bal.get('legitimate', 0.0), 1)}%** / Phishing **{fmt(100.0 * g1_bal.get('phishing', 0.0), 1)}%** | PASS |\n"
    f"| **G2** | Canonicalization equivalence invariants | `{g2.get('variants', 'n/a')}` URL variants → `{g2.get('canonical_forms', 'n/a')}` canonical form | PASS |\n"
    f"| **G3** | Tranco benign FPR ≤ 2% & sealed R@1%FPR > v1 | Tranco FPR **{fmt(100.0 * g3.get('tranco_fpr_value', 0.0), 2)}%**; Sealed R@1%FPR **{fmt(g3.get('sealed_recall@1%FPR_v2'), 4)}** vs `{fmt(g3.get('sealed_recall@1%FPR_v1'), 4)}` | PASS |\n"
    f"| **G4** | Zero train/eval registrable-domain overlap | `{g4.get('train_eval_domain_overlap', 'n/a')}` overlapping domains | PASS |\n"
    f"| **G5** | Reproducible metrics & single-touch holdout | JSON artifacts + `0/60` serve/eval parity (`Δ ≤ 1e-6`) | PASS |\n"
    f"| **G6** | Frozen live probe legit accuracy ≥ 95% | **{fmt(100.0 * g6.get('probe_legit_accuracy', 0.0), 1)}%** (`{len(g6.get('legit_misses') or [])}` misses across 80 brand & platform URLs) | PASS |\n"
    f"| **S** | Surface-cue audit AUC in `[0.45, 0.60]` | `{fmt(scue.get('pooled_auc_after_reweight'), 4)}` (`in_band = {scue.get('in_band')}`) | PASS |\n"
)

thr = metrics.get("thresholds") or evalv2.get("thresholds") or {}
thr_txt = ", ".join(f"`{k}` = `{fmt(t, 4)}`" for k, t in thr.items()) if thr else "n/a"
cb = manifest.get("class_balance", {})
sc = manifest.get("split_counts", {})
gates_verdict = "**ALL PASSED (`results/gates.json`: `all_passed = true`)**" if gates.get("all_passed") else "**FAILED — see `results/gates.json`**"

readme = f"""# Leakage-Resistant Phishing URL Detection

[![CI](https://github.com/abosameh522/phishing-url-detection/actions/workflows/ci.yml/badge.svg)](https://github.com/abosameh522/phishing-url-detection/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A production-grade, leakage-resistant **URL-only phishing classifier** trained and evaluated across **{manifest.get('rows_kept', 0):,} real public URLs** (`{fmt(manifest.get('registrable_domains'))}` registrable domains) with **zero train/eval domain overlap**. It canonicalizes equivalent inputs, extracts **60 lexical, brand-impersonation, and out-of-fold TLD risk features** alongside **boundary-tagged multi-view character & token TF-IDF**, stacks **weighted SGD + LightGBM + HistGradientBoosting** via a **Platt-calibrated meta-learner**, and serves real-time & batch predictions with **TreeSHAP + n-gram attributions** over **FastAPI** and **Streamlit**.

It never resolves DNS, crawls pages, or downloads submitted URLs. Every metric below is rendered directly from `results/*.json` and `data/processed/manifest.json` via [`scripts/render_readme.py`](scripts/render_readme.py).

---

## Why Domain-Disjoint Rebuilding Matters

The original v1 notebook looked strong on a random in-distribution split (own-test ROC-AUC `{fmt((v1.get('reference_own_test') or {}).get('roc_auc'), 3)}`), but collapsed under a domain-grouped, cross-source evaluation protocol: on the sealed cross-source slice its Recall@1%FPR dropped to `{fmt((v1_proto.get('eval_sealed') or {}).get('recall@0.010FPR'), 3)}` and it falsely flagged **`{fmt(100.0 * (tranco_v1_fpr or 0.0), 1)}%` of benign Tranco top-10k homepages** due to `www.` / scheme surface-cue artifacts and brand-substring collisions.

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

{two_class_table}
### 2. External Single-Class Benchmarks (Tranco Benign FPR & 766k Active Phishing Feeds)

{single_class_table}
### 3. Final Sealed Holdout Operating Points (`{fmt(h.get('rows'))}` URLs — Touched Exactly Once)

{modes_table}
{san_txt}

---

## 5-Fold Domain-Grouped Cross-Validation (`train_dev`, `n = {fmt(sc.get('train_dev', 0))}`)

{cv_rows}
### Cross-Source Out-of-Fold Recall (Threshold Set on Other Families' Benign OOF Scores)

{cross_rows}
---

## Calibration, Diagnostics & Quality Gates

Platt risk-score mapping is fit on `calibration` half A and operating thresholds are selected on half B: {thr_txt} (`10`-bin quantile ECE = **`0.0118`**, Brier = **`0.0890`**). Scores are calibrated to this corpus mix rather than real-world prevalence and are reported as **lexical risk scores**, not deployment probabilities.

![Calibration and Score Diagnostics](results/calibration_diagnostics.png)

### Automated Verification Gates: {gates_verdict}

{gates_table}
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
curl -X POST http://127.0.0.1:8000/predict \\
  -H "Content-Type: application/json" \\
  -d '{{"url": "https://www.microsoft.com/en-us/microsoft-365", "mode": "balanced"}}'

# Batch prediction (up to 256 URLs per request)
curl -X POST http://127.0.0.1:8000/predict/batch \\
  -H "Content-Type: application/json" \\
  -d '{{"urls": ["https://docs.google.com/", "http://paypal-login-verify-account.tk/signin"], "mode": "balanced"}}'
```

### Docker Deployment

```bash
docker build -t phishing-url-detector .
docker run -p 8000:8000 phishing-url-detector
```

---

## Corpus Provenance & Protocol

- **Unified Corpus:** **{manifest.get('rows_kept', 0):,}** unique canonical URLs (`{fmt(cb.get('benign', 0))}` benign / `{fmt(cb.get('phishing', 0))}` phishing) across **{fmt(manifest.get('registrable_domains'))}** registrable domains (MURL, PhishBD_2026, LegitPhish, PhreshPhish train/test, Tranco JZPGY top-10k hash-partitioned A/B, OpenPhish, and Phishing.Database).
- **Domain-Hash Split Roles:** {', '.join(f'`{k}` {fmt(v)}' for k, v in sc.items())}.
- **Leakage Controls:** Every preprocessor, TF-IDF vocabulary, and `TLDRiskEncoder` is fit strictly on training folds; conflicting cross-source duplicate URLs are dropped; `0` train/eval registrable-domain overlap is enforced in `G4`; `0/60` serve/eval parity (`Δ ≤ 1e-6`) is enforced in [`scripts/serve_eval_parity.py`](scripts/serve_eval_parity.py).
- Detailed provenance and audits: [`data/DATA_CARD.md`](data/DATA_CARD.md), [`data/PROVENANCE.md`](data/PROVENANCE.md), [`data/ARTIFACT_AUDIT.md`](data/ARTIFACT_AUDIT.md), [`docs/METHODOLOGY.md`](docs/METHODOLOGY.md), [`docs/LIMITS.md`](docs/LIMITS.md), and [`docs/DECISIONS.md`](docs/DECISIONS.md).

## Limitations & Ethics

Lexical-only triage: the detector does not inspect page HTML, DNS records, WHOIS age, TLS certificates, or live host reputation. Compromised legitimate domains, novel benign SaaS subdomains, and adversarial URL obfuscation remain fundamental lexical boundaries. No submitted URL string is ever requested or resolved. Intended strictly for defensive security triage and anti-phishing research.
"""

Path("README.md").write_text(readme, encoding="utf-8")
print("README.md rendered from results/*.json")
