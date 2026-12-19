# Methodology

## 1. Canonicalization & Domain-Disjoint Protocol
The pipeline canonicalizes raw and defanged URL strings (`hxxp[s]://`, `[.]`, uppercase scheme/host, default ports `:80`/`:443`, `www.`/`www2.` prefixes, fragments, and bare trailing slashes), drops malformed strings and cross-source label conflicts, and assigns every registrable domain (`tldextract` public suffix list) deterministically to a single split role (`train_dev`, `validation`, `calibration`, `holdout`, `eval_sealed`, `eval_tranco`, or `eval_fresh`). Zero registrable-domain overlap between training and evaluation roles is enforced by `G4`.

## 2. Feature Engineering & Multi-View Representations
All preprocessors are fit strictly inside training folds:
- **60 Lexical, Structural & Brand-Aware Features (`src/phishing_url_detection/features.py`):** Per-component lengths, ratios, character transitions, and Shannon entropies (host, path, query); brand-disambiguated indicators (`brand_is_exact_reg_domain` vs `brand_in_subdomain`, `brand_in_domain_not_exact`, `brand_in_path_not_reg_domain`, and `typo_brand_distance`); full registrable-domain URL shortener detection (`is_shortener`); PaaS/free-hosting/dynamic-DNS indicators; IP/punycode/non-default port/`@`/suspicious-extension flags; and 2 out-of-fold `TLDRiskEncoder` features (`tld_oof_risk`, `tld_log_freq`).
- **Boundary-Tagged Multi-View TF-IDF:** Separate sparse n-gram views over boundary-tagged hosts (`^{sub}|@{dom}.{suf}$`, char 2–5), path/query strings (char 3–5), and alphanumeric URL tokens (word 1–2), fit per fold on training rows only.

## 3. Calibrated Stacking & Threshold Selection
- **Base Learners (5-Fold `StratifiedGroupKFold` by Registrable Domain):**
  1. Surface-cue sample-weighted linear `SGDClassifier` (log-loss) over multi-view TF-IDF
  2. `LGBMClassifier` over the 60 tabular + OOF TLD features
  3. `HistGradientBoostingClassifier` over the 60 tabular + OOF TLD features
- **Stacking Meta-Learner:** Regularized `LogisticRegression` trained on out-of-fold clipped base-model logits plus explicit structural interaction terms (such as `brand_is_exact_reg_domain × logit(p_lin)`).
- **Split-Half Calibration:** `calibration` half A fits Platt scaling (`LogisticRegression` on meta-learner logits); `calibration` half B selects `strict` (~0.1% FPR), `balanced` (~1% FPR), and `sensitive` (~5% FPR) thresholds. The `holdout` slice is never used for model, hyperparameter, calibration, or threshold selection and is scored once.

## 4. Serve/Eval Parity & Explainability
Evaluation scripts and the FastAPI/Streamlit serving layer share a single scoring path (`score_bundle_batch`), verified to `0/60` mismatches within `1e-6` (`scripts/serve_eval_parity.py`). `URLModel.reasons()` combines top positive linear n-gram contributions with LightGBM `TreeSHAP` (`pred_contrib=True`) lexical attributions. Because corpus class balance does not reflect live internet traffic prevalence, scores are documented and returned as **calibrated lexical risk scores** strictly from URL strings (never resolving or fetching any URL).
