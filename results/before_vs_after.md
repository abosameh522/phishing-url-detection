# Before vs After (`v1` Baseline vs `v4` Calibrated Stack)

Every number is read from `results/v1_rescore.json`, `results/v2_evaluation.json`, and `results/final_holdout.json`.

## Two-Class Domain-Grouped Slices

| Slice | Model | Rows | Recall@1%FPR | ROC-AUC | Average Precision |
|---|---|---:|---:|---:|---:|
| `eval_sealed` | v1 (refit, same train pool) | 263,221 | 0.6831 | 0.9601 | 0.9662 |
| `holdout` | v1 (refit, same train pool) | 154,963 | 0.5436 | 0.9402 | 0.9380 |
| `validation` | v1 (refit, same train pool) | 135,148 | 0.6370 | 0.9671 | 0.9639 |
| `eval_sealed` | **Calibrated Stack (v4)** | **116,964** | **0.9215** | **0.9851** | **0.9922** |
| `holdout` | **Calibrated Stack (v4)** | **109,545** | **0.5586** | **0.9507** | **0.9540** |

## Single-Class External Slices (`balanced` Operating Point)

| Slice | Model | Rows | Measured Rate |
|---|---|---:|---:|
| `eval_tranco` (benign top-10k partition B) | v1 (refit, same train pool) | 2,766 | 20.35% benign FPR |
| `eval_tranco` (benign top-10k partition B) | **Calibrated Stack (v4)** | **2,791** | **0.75% benign FPR** |
| `eval_fresh` (active phishing feeds: OpenPhish + Phishing.Database) | **Calibrated Stack (v4)** | **766,347** | **64.40% flagged** |
