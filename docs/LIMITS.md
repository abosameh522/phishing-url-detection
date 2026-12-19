# Model Limits and Measured Results

This model is a URL-string triage tool. It does not inspect page content, resolve DNS, verify domain ownership, or query live reputation services. A low lexical risk score cannot guarantee that an unknown link is safe.

## Current Verified Build (`v4.0.0` Calibrated Stack)

- **Corpus & Domain-Grouped Splits (`1,609,978` URLs / `732,188` registrable domains):**
  - `train_dev`: `433,463` rows | `validation`: `97,014` rows | `calibration`: `83,854` rows | `holdout`: `109,545` rows (touched once) | `eval_sealed`: `116,964` rows | `eval_tranco`: `2,791` benign top-10k homepages (partition B) | `eval_fresh`: `766,347` active phishing URLs (OpenPhish + Phishing.Database).
  - Zero train/eval registrable-domain overlap (`G4 = 0`).
- **Final Sealed Holdout (`109,545` URLs / `49,932` domains):** ROC-AUC **0.9507** (95% domain-bootstrap CI `0.9442–0.9567`), Average Precision **0.9540** (`0.9490–0.9606`), Recall@1%FPR **0.5586**, Recall@5%FPR **0.7672**.
- **Cross-Source `eval_sealed` (`116,964` URLs / `74,037` domains):** ROC-AUC **0.9851**, Average Precision **0.9922**, Recall@1%FPR **0.9215** (LegitPhish AUC `0.9922` / R@1%FPR `0.9679`; PhreshPhish test AUC `0.9214` / R@1%FPR `0.4716`).
- **External Single-Class Slices (`balanced` threshold `0.9225`):**
  - `eval_tranco`: **0.75% benign FPR** (`21 / 2,791` domains vs v1's `20.4%`).
  - `eval_fresh`: **64.40% flagged** across `766,347` active phishing feed URLs (OpenPhish `70.65%`, Phishing.Database `64.40%`).
- **Frozen Live Probe (`G6`) & Hard Sanity (`302` URLs):**
  - `G6` frozen live probe: **100.0%** legitimate accuracy (`80/80`, `0` misses across major brands and SaaS paths) and **100.0%** informational phishing recall (`30/30`).
  - Hard sanity suite (`192` pathed benign + `110` keyword-free phishing URLs): **87.1%** overall accuracy (**96.4%** legitimate / **70.9%** keyword-free phishing at `balanced`).
- **Calibration & Surface-Cue Diagnostics:**
  - `calibration` half-B 10-bin quantile ECE = **0.0118** (Brier **0.0890**). Because labeled corpus prevalence (`74.8%` phishing) does not match real-world web traffic prevalence, the API reports a **lexical risk score**, not a real-world posterior probability.
  - Surface-cue diagnostic (`S_surface_cue`): pooled grouped AUC after surface-only stratum reweighting is **0.5044** (inside target band `[0.45, 0.60]`).

## Remaining Lexical Boundaries

1. **Compromised legitimate websites & shared PaaS hosting:** When phishing pages are hosted directly under a legitimate high-reputation registrable domain or clean SaaS tenant path with no lexical anomaly, URL-string features alone have limited signal without HTML/DOM or DNS/TLS inspection.
2. **Keyword-free short phishing paths on newly registered domains:** While v4 improved hard-sanity keyword-free phishing detection from `59.1%` to `70.9%`, `29.1%` of short, clean-looking domains without brand tokens or suspicious extensions evade purely lexical detection at the `1%` FPR operating point.
3. **Cross-source difficulty variance:** Recall@1%FPR varies substantially across datasets (`0.9679` on LegitPhish vs `0.4716` on PhreshPhish test, where benign and phishing URLs share complex modern web paths). Always inspect per-source breakdowns rather than pooled metrics alone.
4. **Corpus-relative operating thresholds:** `strict` (`0.9919`), `balanced` (`0.9225`), and `sensitive` (`0.7451`) were chosen on `calibration` half B; production deployments should tune thresholds to local base rates and analyst review capacity.

## Gate Status

All automated verification gates (`G1`, `G2`, `G3`, `G4`, `G5`, `G6`, and `S_surface_cue`) pass (`results/gates.json`: `all_passed = true`). Designed for defensive security triage, SOC enrichment, and anti-phishing research.
