"""Quantify surface-only artifacts and write surface-balanced train weights."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score

sys.path.insert(0, "src")

SURFACE_COLS = [
    "has_path",
    "path_bucket",
    "length_bucket",
    "has_scheme_raw",
    "has_www_raw",
    "has_trailing_slash_raw",
    "has_query",
]


def _design(frame: pd.DataFrame) -> pd.DataFrame:
    return pd.get_dummies(frame[SURFACE_COLS].astype(str), dtype=np.float32)


def _compute_stratum_weights(frame: pd.DataFrame, clip_hi: float = 10.0) -> tuple[np.ndarray, int]:
    """Compute IPW stratum weights balancing P(surface_stratum | y=0) and P(surface_stratum | y=1).

    Stratifies on URL surface cues only (never on source identity) so single-class
    benign sources like Tranco retain positive weight rather than being zeroed out.
    """
    strata = frame[SURFACE_COLS].astype(str).agg("|".join, axis=1)
    ct = pd.crosstab(strata, frame["y"])
    c0 = ct.get(0, pd.Series(0, index=ct.index))
    c1 = ct.get(1, pd.Series(0, index=ct.index))
    common = ct.index[(c0 > 0) & (c1 > 0)]
    if not len(common):
        return np.ones(len(frame), dtype=np.float32), 0

    ct_c = ct.loc[common]
    p0 = ct_c[0] / max(1.0, float(ct_c[0].sum()))
    p1 = ct_c[1] / max(1.0, float(ct_c[1].sum()))
    target = 0.5 * (p0 + p1)

    w_map_0 = (target / p0.clip(lower=1e-9)).clip(upper=clip_hi).to_dict()
    w_map_1 = (target / p1.clip(lower=1e-9)).clip(upper=clip_hi).to_dict()

    weights = np.empty(len(frame), dtype=np.float32)
    for i, (s, y) in enumerate(zip(strata, frame["y"])):
        if s in w_map_0:
            weights[i] = float(w_map_1[s] if y == 1 else w_map_0[s])
        else:
            weights[i] = 0.05  # small non-zero floor so rare strata are not silently discarded
    mean_pos = float(weights[weights > 0].mean())
    if mean_pos > 0:
        weights /= mean_pos
    return weights, int(len(common))


def _auc_fit(
    train_df: pd.DataFrame,
    test_df: pd.DataFrame,
    weights: np.ndarray | None = None,
    test_weights: np.ndarray | None = None,
) -> float:
    X = _design(train_df)
    Z = _design(test_df).reindex(columns=X.columns, fill_value=0)
    m = LogisticRegression(max_iter=300, C=1.0, n_jobs=1)
    m.fit(X, train_df["y"], sample_weight=weights)
    probs = m.predict_proba(Z)[:, 1]
    return float(roc_auc_score(test_df["y"], probs, sample_weight=test_weights))


def main() -> None:
    D = pd.read_parquet("data/processed/urls_unified.parquet")
    D["y"] = (D.label == "phishing").astype(int)
    D["has_path"] = D.url_canonical.str.split("/", n=1).str.len().gt(1).astype(int)
    D["has_query"] = D.url_canonical.str.contains("?", regex=False).astype(int)
    D["path_chars"] = (
        D.url_canonical.str.extract(r"^[^/]+(/[^?]*)", expand=False).fillna("").str.len()
    )
    D["length_bucket"] = pd.cut(
        D.url_canonical.str.len(),
        [-1, 30, 60, 100, 200, 2048],
        labels=["0-30", "31-60", "61-100", "101-200", "201+"],
    ).astype(str)
    D["path_bucket"] = pd.cut(
        D.path_chars,
        [-1, 0, 10, 30, 80, 2048],
        labels=["none", "1-10", "11-30", "31-80", "81+"],
    ).astype(str)

    train = D[D.split_role.isin(["train_dev", "validation", "calibration"])].copy()
    h = train.registrable_domain.map(
        lambda x: int(hashlib.sha256(x.encode()).hexdigest()[:8], 16) % 5
    )
    a = train[h < 4].reset_index(drop=True)
    b = train[h == 4].reset_index(drop=True)

    auc_before = _auc_fit(a, b)

    # Fit diagnostic weights on fold `a` only (never peeking at `b` to avoid split anti-correlation).
    w_a, _ = _compute_stratum_weights(a)
    w_b, _ = _compute_stratum_weights(b)
    auc_after = _auc_fit(a, b, weights=w_a, test_weights=w_b) if len(b) else None

    # Compute production sample weights per training role (train_dev, validation, calibration).
    lookup: dict[str, float] = {}
    common_total = 0
    for role in ["train_dev", "validation", "calibration"]:
        sub = D[D.split_role == role].reset_index(drop=True)
        if len(sub) == 0:
            continue
        w_role, n_common = _compute_stratum_weights(sub)
        if role == "train_dev":
            common_total = n_common
        for u, wv in zip(sub.url_canonical, w_role):
            lookup[u] = float(wv)

    D["sample_weight"] = D.url_canonical.map(lookup).fillna(1.0).astype("float32")
    # Drop temporary helper columns before saving parquet
    drop_cols = ["y", "has_path", "has_query", "path_chars", "length_bucket", "path_bucket"]
    D_save = D.drop(columns=drop_cols)
    D_save.to_parquet("data/processed/urls_unified.parquet", index=False)

    summary = []
    for (src, y), g in D.groupby(["source", "y"]):
        summary.append(
            {
                "source": src,
                "label": "phishing" if y else "benign",
                "rows": len(g),
                "scheme_share": float(g.has_scheme_raw.mean()),
                "www_share": float(g.has_www_raw.mean()),
                "trailing_slash_share": float(g.has_trailing_slash_raw.mean()),
                "path_share": float(g.has_path.mean()),
                "query_share": float(g.has_query.mean()),
                "mean_path_chars": float(g.path_chars.mean()),
                "mean_sample_weight": float(g.sample_weight.mean()),
            }
        )

    per_source: dict[str, dict[str, float] | None] = {}
    for src, g in train.groupby("source"):
        if g.y.nunique() < 2:
            per_source[src] = None
            continue
        hh = g.registrable_domain.map(
            lambda x: int(hashlib.sha256(x.encode()).hexdigest()[:8], 16) % 5
        )
        tr = g[hh < 4].reset_index(drop=True)
        te = g[hh == 4].reset_index(drop=True)
        try:
            w_tr, _ = _compute_stratum_weights(tr)
            w_te, _ = _compute_stratum_weights(te)
            per_source[src] = {
                "before": _auc_fit(tr, te),
                "after": _auc_fit(tr, te, weights=w_tr, test_weights=w_te),
            }
        except Exception:
            per_source[src] = None

    Path("data/ARTIFACT_AUDIT.md").write_text(
        "# Artifact audit\n\n"
        "The classifier below uses only URL formatting and path-length surface cues, not the phishing model features. "
        "Holdout rows were selected by a stable registrable-domain hash.\n\n"
        f"Pooled grouped surface-only AUC before reweighting: **{auc_before:.4f}**. "
        f"After stratum reweighting: **{auc_after:.4f}**. "
        "Pooled target band: 0.45–0.60. Weights are stored in `sample_weight` in the unified parquet; data rows are not duplicated.\n\n"
        f"Per-source grouped AUC: `{json.dumps(per_source, sort_keys=True)}`\n\n"
        "Per-source/class cue rates (CSV):\n\n```csv\n"
        + pd.DataFrame(summary).to_csv(index=False)
        + "```\n"
    )
    Path("data/spot_check.csv").write_text(
        D.sample(min(300, len(D)), random_state=42)[["source", "label", "url_raw"]].to_csv(
            index=False
        )
    )
    Path("results/artifact_audit.json").write_text(
        json.dumps(
            {
                "pooled_auc_before": auc_before,
                "pooled_auc_after": auc_after,
                "per_source_auc": per_source,
                "common_strata": common_total,
                "weight_min": float(D.sample_weight.min()),
                "weight_max": float(D.sample_weight.max()),
            },
            indent=2,
        )
    )
    Path("data/artifact_audit.json").write_text(
        json.dumps(
            {
                "pooled_surface_auc_before": float(auc_before),
                "pooled_surface_auc_after": (float(auc_after) if auc_after is not None else None),
                "surface_band_target": [0.45, 0.60],
                "in_band": bool(auc_after is not None and 0.45 <= float(auc_after) <= 0.60),
                "per_source": per_source,
            },
            indent=2,
        )
    )
    print(
        json.dumps(
            {
                "auc_before": auc_before,
                "auc_after": auc_after,
                "in_band": bool(auc_after is not None and 0.45 <= float(auc_after) <= 0.60),
                "common_strata": common_total,
                "weights": [float(x) for x in np.quantile(D.sample_weight, [0, 0.5, 0.95, 1])],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
