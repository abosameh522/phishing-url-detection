from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib
import numpy as np
from scipy.sparse import hstack as sp_hstack

from .canonical import canonicalize
from .features import (
    FEATURE_NAMES,
    featurize,
    reasons,
    split_url_views,
    tld_values,
)


def _logit(p: np.ndarray, eps: float = 1e-6) -> np.ndarray:
    p_clip = np.clip(np.asarray(p, dtype=np.float64), eps, 1.0 - eps)
    return np.log(p_clip / (1.0 - p_clip))


def build_meta_features(
    X_lex: np.ndarray,
    p_lgbm: np.ndarray,
    p_hgb: np.ndarray,
    p_lin: np.ndarray,
) -> np.ndarray:
    """Build stacking meta-learner inputs: clipped base logits + brand/structural interactions."""
    idx_exact = FEATURE_NAMES.index("brand_is_exact_reg_domain")
    idx_path = FEATURE_NAMES.index("has_path")
    idx_short = FEATURE_NAMES.index("is_shortener")
    exact = X_lex[:, idx_exact].astype(np.float64)
    ll = _logit(p_lgbm, eps=1e-3)
    lh = _logit(p_hgb, eps=1e-3)
    ln = _logit(p_lin, eps=1e-3)
    return np.column_stack(
        [
            ll,
            lh,
            ln,
            exact,
            exact * ln,
            X_lex[:, idx_path].astype(np.float64),
            X_lex[:, idx_short].astype(np.float64),
        ]
    )


def _calibrate(p: np.ndarray | list[float], cal: dict[str, Any] | None) -> np.ndarray:
    cal = cal or {}
    z = _logit(np.asarray(p, dtype=np.float64))
    a = float(cal.get("a", 1.0))
    b = float(cal.get("b", 0.0))
    q = np.clip(a * z + b, -35.0, 35.0)
    return 1.0 / (1.0 + np.exp(-q))


def _transform_text(bundle: dict[str, Any], canonical_urls: list[str]):
    if "tfidf_host" in bundle:
        hosts, pqs, fulls = split_url_views(canonical_urls)
        return sp_hstack(
            [
                bundle["tfidf_host"].transform(hosts),
                bundle["tfidf_path"].transform(pqs),
                bundle["tfidf_tok"].transform(fulls),
            ],
            format="csr",
        )
    return bundle["tfidf"].transform([u.lower() for u in canonical_urls])


def _tab_features(bundle: dict[str, Any], canonical_urls: list[str]) -> tuple[np.ndarray, np.ndarray]:
    X_lex = featurize(canonical_urls)
    tld_enc = bundle.get("tld_risk_encoder")
    if tld_enc is not None:
        X_tld = tld_enc.transform(tld_values(canonical_urls))
        X_tab = np.hstack([X_lex, X_tld]).astype(np.float32)
    else:
        X_tab = X_lex
    return X_lex, X_tab


def score_bundle_batch(
    bundle: dict[str, Any],
    urls: list[str],
    *,
    already_canonical: bool = False,
    return_tabular: bool = False,
) -> np.ndarray | tuple[np.ndarray, np.ndarray]:
    """Single canonical scoring path shared by serving (API/UI) and evaluation."""
    if not urls:
        empty = np.empty(0, dtype=np.float64)
        return (empty, np.empty((0, 0), dtype=np.float32)) if return_tabular else empty

    canonical_urls = list(urls) if already_canonical else [canonicalize(u) for u in urls]
    X_lex, X_tab = _tab_features(bundle, canonical_urls)
    kind = bundle.get("kind")

    if kind == "calibrated_stack_v4":
        p_lgbm = bundle["lgbm"].predict_proba(X_tab)[:, 1]
        p_hgb = bundle["hgb"].predict_proba(X_tab)[:, 1]
        p_lin = bundle["lr"].predict_proba(_transform_text(bundle, canonical_urls))[:, 1]
        meta_in = build_meta_features(X_lex, p_lgbm, p_hgb, p_lin)
        raw = bundle["meta"].predict_proba(meta_in)[:, 1]
    elif kind == "stack":
        p_lgbm = bundle["lgbm"].predict_proba(X_tab)[:, 1]
        p_lin = bundle["lr"].predict_proba(_transform_text(bundle, canonical_urls))[:, 1]
        w = float(bundle.get("w_text", 0.5))
        raw = w * p_lin + (1.0 - w) * p_lgbm
    else:
        raw = bundle["model"].predict_proba(X_tab)[:, 1]

    probs = _calibrate(raw, bundle.get("calibration"))
    if return_tabular:
        return probs, X_tab
    return probs


class URLModel:
    def __init__(self, bundle: dict[str, Any]):
        self.bundle = bundle

    def _format_prediction(
        self,
        canonical_url: str,
        prob: float,
        mode: str,
        x_tab_row: np.ndarray | None = None,
    ) -> dict[str, Any]:
        thresholds = self.bundle["thresholds"]
        if mode not in thresholds:
            mode = "balanced"
        t = float(thresholds.get(mode, thresholds["balanced"]))
        flagged = prob >= t
        rs = reasons(canonical_url, self.bundle, x_full=x_tab_row)
        if flagged:
            if not rs:
                rs = [f"model score {prob:.3f} exceeds the {mode} review threshold {t:.3f}"]
        else:
            rs = [
                r
                for r in rs
                if not r.startswith("character pattern ")
                and not r.startswith("lexical driver: ")
            ]
            if not rs:
                rs = [f"model score {prob:.3f} is below the {mode} review threshold {t:.3f}"]
        return {
            "risk_score": round(float(prob), 6),
            "score_type": "calibrated lexical risk score (not a real-world probability)",
            "class": "phishing" if flagged else "legitimate",
            "mode": mode,
            "threshold": t,
            "canonical_url": canonical_url,
            "reasons": rs,
            "model_version": self.bundle.get("version", "4.0.0"),
            "disclaimer": (
                "Lexical URL assessment only. A low score does not prove a URL is safe; "
                "verify suspicious links with a trusted security service."
            ),
        }

    def predict(self, url: str, mode: str = "balanced") -> dict[str, Any]:
        if mode not in self.bundle.get("thresholds", {}):
            mode = "balanced"
        c = canonicalize(url)
        probs, X_tab = score_bundle_batch(
            self.bundle, [c], already_canonical=True, return_tabular=True
        )
        return self._format_prediction(c, float(probs[0]), mode, x_tab_row=X_tab[:1])

    def predict_batch(self, urls: list[str], mode: str = "balanced") -> list[dict[str, Any]]:
        if mode not in self.bundle.get("thresholds", {}):
            mode = "balanced"
        valid_indices: list[int] = []
        valid_canon: list[str] = []
        results: list[dict[str, Any] | None] = [None] * len(urls)
        version = self.bundle.get("version", "4.0.0")

        for i, raw in enumerate(urls):
            try:
                c = canonicalize(raw)
                valid_indices.append(i)
                valid_canon.append(c)
            except ValueError as exc:
                results[i] = {
                    "error": str(exc),
                    "class": "unknown",
                    "model_version": version,
                }

        if valid_canon:
            probs, X_tab = score_bundle_batch(
                self.bundle, valid_canon, already_canonical=True, return_tabular=True
            )
            for j, orig_idx in enumerate(valid_indices):
                results[orig_idx] = self._format_prediction(
                    valid_canon[j], float(probs[j]), mode, x_tab_row=X_tab[j : j + 1]
                )

        return [r for r in results if r is not None]


def load(path: str | Path = "results/model_bundle.joblib") -> URLModel:
    return URLModel(joblib.load(path))
