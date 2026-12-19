# Quality Gates Verification Record

All automated verification gates (`G1`–`G6`) and the surface-cue diagnostic (`S_surface_cue`) **PASS** (`results/gates.json`: `all_passed = true`).

| Gate | Contract | Verified Result | Status |
|---|---|---|---|
| **G1** | Easy sanity fixture accuracy (`balanced` threshold `0.9225`) | Legitimate **100.0%** / Phishing **100.0%** | **PASS** |
| **G2** | URL canonicalization invariance | `8` equivalent variants → `1` canonical form | **PASS** |
| **G3** | External Tranco benign FPR ≤ 2.0% & cross-source `eval_sealed` R@1%FPR > v1 | Tranco FPR **0.75%** (`2,791` domains); Sealed R@1%FPR **0.9215** vs v1 `0.6831` | **PASS** |
| **G4** | Zero train/eval registrable-domain overlap | `0` overlapping registrable domains across `732,188` domains | **PASS** |
| **G5** | Reproducible metrics artifacts & single-touch holdout | `results/model_metrics_v2.json`, `results/final_holdout.json`, `0/60` serve/eval parity (`Δ ≤ 1e-6`) | **PASS** |
| **G6** | Frozen 80-URL live legitimate brand/platform probe ≥ 95% accuracy | **100.0%** legitimate accuracy (`0` misses; phishing probe recall **100.0%**) | **PASS** |
| **S_surface_cue** | Surface-only classifier grouped AUC in `[0.45, 0.60]` after stratum reweighting | **0.5044** (`in_band = true`) | **PASS** |

*Historical note:* Prior v3 iterations failed `G1`, `G6`, and `S_surface_cue` due to unguarded brand-substring collisions (`brand_host` firing on exact genuine brand domains such as `microsoft.com`, `netflix.com`, `linkedin.com`, `dropbox.com`, `instagram.com`, and `docs.google.com`) and inverted surface-cue reweighting. Splitting brand indicators into `brand_is_exact_reg_domain` vs. impersonation signals (`brand_in_subdomain`, `brand_in_domain_not_exact`, `brand_in_path_not_reg_domain`) and stratifying surface-cue weights strictly on URL surface cues resolved all three failures.
