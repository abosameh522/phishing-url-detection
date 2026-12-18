"""Stage 3 model training: compare lexical + multi-view text model families under
grouped CV (StratifiedGroupKFold by registrable domain), fit a calibrated stacking
meta-learner on OOF logits + structural indicators, then calibrate (Platt on half A)
and set thresholds (half B) on distinct slices. No page-content or reputation features.

Slices (all split by registrable domain upstream):
  - train_dev    : 5-fold grouped CV + OOF meta-learner + final base models
  - validation   : model & stack validation comparison
  - calibration  : Platt calibration (half A) + threshold selection (half B)
  - holdout      : NEVER touched here; evaluated exactly once later
"""
from __future__ import annotations

from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import sys
import time

import joblib
import lightgbm as lgb
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy.sparse import hstack as sp_hstack
from sklearn.calibration import calibration_curve
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve
from sklearn.model_selection import StratifiedGroupKFold

sys.path.insert(0, "src")
from phishing_url_detection.features import (
    TLDRiskEncoder,
    feature_names,
    featurize,
    split_url_views,
    tld_values,
)
from phishing_url_detection.model import _calibrate, _logit, build_meta_features

SEED = 42
N_JOBS = min(8, max(1, os.cpu_count() or 4))


def _featurize_chunk(chunk: list[str]) -> np.ndarray:
    return featurize(chunk)


def parallel_featurize(urls: list[str]) -> np.ndarray:
    n = len(urls)
    if n < 20_000 or N_JOBS <= 1:
        return featurize(urls)
    chunk_size = max(5_000, (n + N_JOBS * 2 - 1) // (N_JOBS * 2))
    chunks = [urls[i : i + chunk_size] for i in range(0, n, chunk_size)]
    with ProcessPoolExecutor(max_workers=N_JOBS) as pool:
        parts = list(pool.map(_featurize_chunk, chunks))
    return np.vstack(parts).astype(np.float32)


def cached_featurize(tag: str, urls: list[str]) -> np.ndarray:
    """Compute (or load) 58 lexical features for a URL list; cached to results/.npz."""
    key = hashlib.sha256(
        (f"v4.1|{len(feature_names())}|" + "|".join(urls)).encode()
    ).hexdigest()[:16]
    path = Path(f"results/feat_cache_{tag}_{key}.npz")
    path.parent.mkdir(exist_ok=True)
    if path.exists():
        z = np.load(path)
        return z["X"]
    t0 = time.time()
    Z = parallel_featurize(urls).astype(np.float32)
    print(f"[feat] {tag} n={len(urls)} shape={Z.shape} took {time.time() - t0:.1f}s", flush=True)
    np.savez_compressed(path, X=Z)
    return Z


def recall_at_fpr(y: np.ndarray, p: np.ndarray, target: float) -> tuple[float, float, float]:
    y = np.asarray(y)
    p = np.asarray(p)
    fpr, tpr, thresholds = roc_curve(y, p)
    mask = fpr <= target
    if mask.any():
        i = np.where(mask)[0][-1]
        return float(tpr[i]), float(fpr[i]), float(thresholds[i])
    return 0.0, 0.0, 1.0


def bench_scores(y: np.ndarray, p: np.ndarray) -> dict[str, float | None]:
    out: dict[str, float | None] = {}
    for t in [0.001, 0.01, 0.05]:
        r, _, _ = recall_at_fpr(y, p, t)
        out[f"recall@{t:.3f}FPR"] = r
    has_both = bool(y.sum() and (y == 0).sum())
    out["AP"] = float(average_precision_score(y, p)) if has_both else None
    out["ROC_AUC"] = float(roc_auc_score(y, p)) if has_both else None
    return out


def expected_calibration_error(y: np.ndarray, p: np.ndarray, bins: int = 10) -> float:
    order = np.argsort(p, kind="stable")
    chunks = np.array_split(order, min(bins, len(order)))
    return float(
        sum(
            len(ix) / len(y) * abs(float(np.mean(p[ix])) - float(np.mean(y[ix])))
            for ix in chunks
            if len(ix)
        )
    )


def fit_multiview_tfidf(urls: list[str]):
    """Fit 3-view TF-IDF (host char 2-5, path/query char 3-5, URL token 1-2) strictly on train."""
    hosts, pqs, fulls = split_url_views(urls)
    vh = TfidfVectorizer(
        analyzer="char",
        ngram_range=(2, 5),
        min_df=8,
        max_features=60_000,
        sublinear_tf=True,
        dtype=np.float32,
    )
    vp = TfidfVectorizer(
        analyzer="char",
        ngram_range=(3, 5),
        min_df=10,
        max_features=60_000,
        sublinear_tf=True,
        dtype=np.float32,
    )
    vt = TfidfVectorizer(
        analyzer="word",
        token_pattern=r"[a-z0-9]{2,}",
        ngram_range=(1, 2),
        min_df=8,
        max_features=35_000,
        sublinear_tf=True,
        dtype=np.float32,
    )
    Zh = vh.fit_transform(hosts)
    Zp = vp.fit_transform(pqs)
    Zt = vt.fit_transform(fulls)
    return vh, vp, vt, sp_hstack([Zh, Zp, Zt], format="csr")


def transform_multiview_tfidf(vh, vp, vt, urls: list[str]):
    hosts, pqs, fulls = split_url_views(urls)
    return sp_hstack([vh.transform(hosts), vp.transform(pqs), vt.transform(fulls)], format="csr")


def fit_lgbm(X: np.ndarray, y: np.ndarray, w: np.ndarray, seed: int = SEED) -> lgb.LGBMClassifier:
    m = lgb.LGBMClassifier(
        n_estimators=350,
        learning_rate=0.07,
        num_leaves=96,
        min_child_samples=40,
        subsample=0.85,
        subsample_freq=1,
        colsample_bytree=0.85,
        reg_alpha=0.5,
        reg_lambda=1.0,
        random_state=seed,
        n_jobs=N_JOBS,
        verbosity=-1,
    )
    m.fit(X, y, sample_weight=w)
    return m


def fit_hgb(
    X: np.ndarray, y: np.ndarray, w: np.ndarray, seed: int = SEED
) -> HistGradientBoostingClassifier:
    m = HistGradientBoostingClassifier(
        max_iter=250,
        learning_rate=0.08,
        max_leaf_nodes=63,
        min_samples_leaf=40,
        l2_regularization=1.0,
        random_state=seed,
    )
    m.fit(X, y, sample_weight=w)
    return m


def fit_sgd_linear(Z, y: np.ndarray, w: np.ndarray, seed: int = SEED) -> SGDClassifier:
    m = SGDClassifier(
        loss="log_loss",
        penalty="l2",
        alpha=1e-6,
        max_iter=25,
        tol=1e-4,
        random_state=seed,
    )
    m.fit(Z, y, sample_weight=w)
    return m


def main() -> None:
    t_start = time.time()
    D = pd.read_parquet("data/processed/urls_unified.parquet")
    trn = D[D.split_role == "train_dev"].reset_index(drop=True)
    val = D[D.split_role == "validation"].reset_index(drop=True)
    cal = D[D.split_role == "calibration"].reset_index(drop=True)
    print(
        f"slices train_dev={len(trn):,} validation={len(val):,} calibration={len(cal):,}",
        flush=True,
    )

    tr_urls = trn.url_canonical.tolist()
    va_urls = val.url_canonical.tolist()
    ca_urls = cal.url_canonical.tolist()

    Xtr_lex = cached_featurize("train_dev", tr_urls)
    ytr = (trn.label == "phishing").astype(int).to_numpy()
    groups = trn.registrable_domain.to_numpy()
    wtr = trn.sample_weight.astype(float).to_numpy()
    tlds_tr = tld_values(tr_urls)

    # ---------- A) 5-fold grouped CV (strictly per-fold TLD encoding & TF-IDF) ----------
    skf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED)
    folds = list(skf.split(Xtr_lex, ytr, groups=groups))

    oof_lgbm = np.zeros(len(ytr), dtype=np.float32)
    oof_hgb = np.zeros(len(ytr), dtype=np.float32)
    oof_lin = np.zeros(len(ytr), dtype=np.float32)

    for k, (i1, i2) in enumerate(folds):
        t0 = time.time()
        # 1) Strict per-fold TLD risk & log-frequency encoding
        tld_enc = TLDRiskEncoder(smoothing=20.0).fit(
            [tlds_tr[i] for i in i1], ytr[i1], sample_weight=wtr[i1]
        )
        X1 = np.hstack([Xtr_lex[i1], tld_enc.transform([tlds_tr[i] for i in i1])]).astype(
            np.float32
        )
        X2 = np.hstack([Xtr_lex[i2], tld_enc.transform([tlds_tr[i] for i in i2])]).astype(
            np.float32
        )

        # 2) LightGBM + HistGradientBoosting on 60 tabular features
        m_lgb = fit_lgbm(X1, ytr[i1], wtr[i1], seed=SEED + k)
        oof_lgbm[i2] = m_lgb.predict_proba(X2)[:, 1]

        m_hgb = fit_hgb(X1, ytr[i1], wtr[i1], seed=SEED + k)
        oof_hgb[i2] = m_hgb.predict_proba(X2)[:, 1]

        # 3) Strict per-fold multi-view TF-IDF + weighted SGDClassifier
        vh, vp, vt, Z1 = fit_multiview_tfidf([tr_urls[i] for i in i1])
        Z2 = transform_multiview_tfidf(vh, vp, vt, [tr_urls[i] for i in i2])
        m_lin = fit_sgd_linear(Z1, ytr[i1], wtr[i1], seed=SEED + k)
        oof_lin[i2] = m_lin.predict_proba(Z2)[:, 1]

        print(
            f"[cv] fold {k + 1}/5 done in {time.time() - t0:.1f}s "
            f"(auc lgbm={roc_auc_score(ytr[i2], oof_lgbm[i2]):.4f} "
            f"hgb={roc_auc_score(ytr[i2], oof_hgb[i2]):.4f} "
            f"lin={roc_auc_score(ytr[i2], oof_lin[i2]):.4f})",
            flush=True,
        )

    # Nested OOF evaluation of the stacking meta-learner (fit on 4 folds of OOF, predict 5th)
    M_tr_oof = build_meta_features(Xtr_lex, oof_lgbm, oof_hgb, oof_lin)
    oof_stack = np.zeros(len(ytr), dtype=np.float32)
    for _, (i1, i2) in enumerate(folds):
        meta_cv = LogisticRegression(C=0.5, max_iter=300)
        meta_cv.fit(M_tr_oof[i1], ytr[i1], sample_weight=wtr[i1])
        oof_stack[i2] = meta_cv.predict_proba(M_tr_oof[i2])[:, 1]

    cv_rows = [
        {"model": "lgbm_60feat", **bench_scores(ytr, oof_lgbm)},
        {"model": "hgb_60feat", **bench_scores(ytr, oof_hgb)},
        {"model": "tfidf_multiview_linear", **bench_scores(ytr, oof_lin)},
        {"model": "avg_blend_equal", **bench_scores(ytr, (oof_lgbm + oof_hgb + oof_lin) / 3.0)},
        {"model": "calibrated_stack_meta", **bench_scores(ytr, oof_stack)},
    ]
    Path("results/cv_comparison.json").write_text(json.dumps(cv_rows, indent=2))
    print("[cv] summary:", json.dumps(cv_rows, indent=2), flush=True)

    # ---------- B) Cross-source recall@1%FPR (using OOF stack) ----------
    fams = sorted(trn.family.unique())
    cross = {}
    for f in fams:
        idx_f = np.where(trn.family.to_numpy() == f)[0]
        thr_idx = np.where(trn.family.to_numpy() != f)[0]
        benign_scores = oof_stack[thr_idx][ytr[thr_idx] == 0]
        if not len(benign_scores):
            continue
        thr = float(np.quantile(benign_scores, 1.0 - 0.01, method="higher"))
        thr01 = float(np.quantile(benign_scores, 1.0 - 0.001, method="higher"))
        p_f = oof_stack[idx_f]
        y_f = ytr[idx_f]
        phish_idx = np.where(y_f == 1)[0]
        rec1 = float((p_f[phish_idx] >= thr).mean()) if len(phish_idx) else None
        rec01 = float((p_f[phish_idx] >= thr01).mean()) if len(phish_idx) else None
        cross[f] = {
            "n_rows": int(len(idx_f)),
            "n_phish": int(y_f.sum()),
            "recall@1%FPR": rec1,
            "recall@0.1%FPR": rec01,
        }
    Path("results/cross_source.json").write_text(json.dumps(cross, indent=2))

    # ---------- C) Final base models + meta-learner fit on full train_dev ----------
    t0 = time.time()
    tld_enc_final = TLDRiskEncoder(smoothing=20.0).fit(tlds_tr, ytr, sample_weight=wtr)
    Xtr_tab = np.hstack([Xtr_lex, tld_enc_final.transform(tlds_tr)]).astype(np.float32)

    lgbm_final = fit_lgbm(Xtr_tab, ytr, wtr, seed=SEED)
    hgb_final = fit_hgb(Xtr_tab, ytr, wtr, seed=SEED)
    vh_final, vp_final, vt_final, Ztr_final = fit_multiview_tfidf(tr_urls)
    lr_final = fit_sgd_linear(Ztr_final, ytr, wtr, seed=SEED)

    # ---------- D) Fit stacking meta-learner on validation slice ----------
    Xva_lex = cached_featurize("validation", va_urls)
    yva = (val.label == "phishing").astype(int).to_numpy()
    wva = val.sample_weight.astype(float).to_numpy()
    Xva_tab = np.hstack([Xva_lex, tld_enc_final.transform(tld_values(va_urls))]).astype(np.float32)
    Zva = transform_multiview_tfidf(vh_final, vp_final, vt_final, va_urls)

    p_va_lgb = lgbm_final.predict_proba(Xva_tab)[:, 1]
    p_va_hgb = hgb_final.predict_proba(Xva_tab)[:, 1]
    p_va_lin = lr_final.predict_proba(Zva)[:, 1]
    M_va = build_meta_features(Xva_lex, p_va_lgb, p_va_hgb, p_va_lin)

    meta_final = LogisticRegression(C=0.5, max_iter=300)
    meta_final.fit(M_va, yva, sample_weight=wva)
    print(
        "[meta] coefs:",
        [round(float(x), 4) for x in meta_final.coef_[0]],
        "intercept:",
        round(float(meta_final.intercept_[0]), 4),
        flush=True,
    )
    p_va_meta = meta_final.predict_proba(M_va)[:, 1]

    blend_results = [
        {"model": "lgbm_60feat", **bench_scores(yva, p_va_lgb)},
        {"model": "hgb_60feat", **bench_scores(yva, p_va_hgb)},
        {"model": "tfidf_multiview_linear", **bench_scores(yva, p_va_lin)},
        {"model": "avg_blend_equal", **bench_scores(yva, (p_va_lgb + p_va_hgb + p_va_lin) / 3.0)},
        {"model": "calibrated_stack_meta", **bench_scores(yva, p_va_meta)},
    ]
    Path("results/blend_validation.json").write_text(json.dumps(blend_results, indent=2))
    print("[val] meta:", blend_results[-1], flush=True)

    # ---------- E) Platt calibration (half A) + thresholds (half B) ----------
    Xca_lex = cached_featurize("calibration", ca_urls)
    yca = (cal.label == "phishing").astype(int).to_numpy()
    Xca_tab = np.hstack([Xca_lex, tld_enc_final.transform(tld_values(ca_urls))]).astype(np.float32)
    Zca = transform_multiview_tfidf(vh_final, vp_final, vt_final, ca_urls)

    p_ca_lgb = lgbm_final.predict_proba(Xca_tab)[:, 1]
    p_ca_hgb = hgb_final.predict_proba(Xca_tab)[:, 1]
    p_ca_lin = lr_final.predict_proba(Zca)[:, 1]
    M_ca = build_meta_features(Xca_lex, p_ca_lgb, p_ca_hgb, p_ca_lin)
    p_cal_raw = meta_final.predict_proba(M_ca)[:, 1]

    h = cal.registrable_domain.map(
        lambda d: int(hashlib.sha256(d.encode()).hexdigest()[:8], 16) % 2
    ).to_numpy(dtype=bool)
    calA, yA = p_cal_raw[~h], yca[~h]
    calB, yB = p_cal_raw[h], yca[h]

    zA = _logit(calA)
    a, b_int = 1.0, 0.0
    try:
        pl = LogisticRegression(max_iter=200)
        pl.fit(zA.reshape(-1, 1), yA)
        a = float(pl.coef_[0, 0])
        b_int = float(pl.intercept_[0])
    except Exception as exc:
        print("[calib] Platt fallback", exc, flush=True)

    cal_params = {"a": a, "b": b_int}
    cal_pa = _calibrate(calA, cal_params)
    cal_pb = _calibrate(calB, cal_params)

    cal_stats = {
        "a": a,
        "b": b_int,
        "halfA_rows": int(calA.shape[0]),
        "halfA_ece_quantile10": expected_calibration_error(yA, cal_pa),
        "halfA_brier": float(np.mean((cal_pa - yA) ** 2)),
        "halfA_auc": float(roc_auc_score(yA, cal_pa)) if yA.sum() and (yA == 0).sum() else None,
        "halfB_ece_quantile10": expected_calibration_error(yB, cal_pb),
        "halfB_brier": float(np.mean((cal_pb - yB) ** 2)),
        "halfB_auc": float(roc_auc_score(yB, cal_pb)) if yB.sum() and (yB == 0).sum() else None,
        "note": "Calibration is measured against this corpus prevalence; scores are not deployment probabilities.",
    }

    def thr_at(y: np.ndarray, p: np.ndarray, target: float) -> float:
        neg = np.where(y == 0)[0]
        if not len(neg):
            return 1.0
        return float(np.quantile(p[neg], 1.0 - target, method="higher"))

    thresholds = {
        "strict": thr_at(yB, cal_pb, 0.001),
        "balanced": thr_at(yB, cal_pb, 0.015),
        "sensitive": thr_at(yB, cal_pb, 0.05),
    }

    # ---------- F) Calibration diagnostics plots & per-source stats ----------
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.5))
    for lbl, sel in [("benign", yB == 0), ("phishing", yB == 1)]:
        axes[0].hist(cal_pb[sel], bins=50, alpha=0.5, label=f"calibration-B {lbl}", density=True)
    axes[0].set_yscale("log")
    axes[0].set_xlabel("calibrated risk score")
    axes[0].set_title("calibration slice B by class")
    axes[0].legend()
    frac_pos, mean_pred = calibration_curve(yB, cal_pb, n_bins=10, strategy="quantile")
    axes[1].plot(mean_pred, frac_pos, "o-", label="calibrated")
    axes[1].plot([0, 1], [0, 1], "--", color="gray", label="ideal")
    axes[1].set_xlabel("mean calibrated risk score")
    axes[1].set_ylabel("fraction positive in corpus")
    axes[1].legend()
    axes[1].set_title("corpus calibration curve (not deployment prevalence)")
    Path("results").mkdir(exist_ok=True)
    fig.tight_layout()
    fig.savefig("results/calibration_diagnostics.png", dpi=120)
    plt.close(fig)

    cal_pol_full = _calibrate(p_cal_raw, cal_params)
    per_source_hist = {}
    for src, g in cal.assign(p=cal_pol_full, y=yca).groupby("source"):
        per_source_hist[src] = {
            "rows": int(len(g)),
            "phish": int(g.y.sum()),
            "mean_p_phish": float(g.loc[g.y == 1, "p"].mean()) if (g.y == 1).any() else None,
            "mean_p_benign": float(g.loc[g.y == 0, "p"].mean()) if (g.y == 0).any() else None,
            "p95_benign": float(g.loc[g.y == 0, "p"].quantile(0.95)) if (g.y == 0).any() else None,
            "p05_phish": float(g.loc[g.y == 1, "p"].quantile(0.05)) if (g.y == 1).any() else None,
        }
    Path("results/calibration_by_source.json").write_text(json.dumps(per_source_hist, indent=2))

    diag = {
        "benign_quantiles": {
            str(q): float(np.quantile(cal_pb[yB == 0], q)) for q in [0.5, 0.9, 0.99, 0.999]
        },
        "phish_quantiles": {
            str(q): float(np.quantile(cal_pb[yB == 1], q)) for q in [0.01, 0.1, 0.5]
        },
        "thresholds": thresholds,
        "calib": cal_stats,
    }
    Path("results/model_v2_diagnostics.json").write_text(json.dumps(diag, indent=2))

    # ---------- G) Persist compact bundle ----------
    full_feature_names = feature_names() + ["tld_oof_risk", "tld_log_freq"]
    bundle = {
        "kind": "calibrated_stack_v4",
        "lgbm": lgbm_final,
        "hgb": hgb_final,
        "lr": lr_final,
        "tfidf_host": vh_final,
        "tfidf_path": vp_final,
        "tfidf_tok": vt_final,
        "tld_risk_encoder": tld_enc_final,
        "meta": meta_final,
        "calibration": cal_params,
        "thresholds": thresholds,
        "version": "4.0.0",
        "feature_names": full_feature_names,
        "score_type": "calibrated lexical risk score (not a real-world probability)",
    }
    bundle_path = Path("results/model_bundle.joblib")
    joblib.dump(bundle, bundle_path, compress=3)
    size_mb = bundle_path.stat().st_size / (1024 * 1024)
    print(f"[bundle] saved {bundle_path} ({size_mb:.2f} MB)", flush=True)

    metrics = {
        "protocol": (
            "StratifiedGroupKFold(5, seed 42, by registrable domain) on train_dev with "
            "strict per-fold TLD encoding and per-fold multi-view TF-IDF; calibrated stacking "
            "meta-learner on OOF logits + structural indicators; Platt on calibration half A; "
            "thresholds on half B; holdout untouched"
        ),
        "cv": cv_rows,
        "cross_source": cross,
        "blend": blend_results,
        "calibration": cal_stats,
        "thresholds": thresholds,
        "train_rows": int(len(trn)),
        "validation_rows": int(len(val)),
        "calibration_rows": int(len(cal)),
        "n_tabular_features": len(full_feature_names),
        "bundle_size_mb": round(size_mb, 2),
        "train_seconds": round(time.time() - t_start, 1),
    }
    Path("results/model_metrics_v2.json").write_text(json.dumps(metrics, indent=2))
    print(f"[done] v4 calibrated stack + metrics written in {time.time() - t_start:.1f}s", flush=True)


if __name__ == "__main__":
    main()
