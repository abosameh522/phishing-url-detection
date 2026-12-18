"""Unit and integration tests for canonicalization, lexical features, calibration, and parity."""
from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest

from phishing_url_detection.canonical import canonicalize
from phishing_url_detection.features import (
    FEATURE_NAMES,
    TLDRiskEncoder,
    feature_names,
    featurize,
    featurize_one,
)
from phishing_url_detection.model import _calibrate, load, score_bundle_batch


def _feat_dict(url: str) -> dict[str, float]:
    vec = featurize_one(url)
    return dict(zip(FEATURE_NAMES, [float(v) for v in vec]))


def test_canonical_format_invariance() -> None:
    variants = [
        "https://www.google.com/",
        "http://google.com",
        "www.google.com",
        "www2.google.com",
        "google.com/",
        "http://google.com:80/",
        "https://google.com?",
    ]
    assert len({canonicalize(x) for x in variants}) == 1


def test_canonical_defang_and_error_handling() -> None:
    assert canonicalize("hxxps://example[.]com/login") == "example.com/login"
    with pytest.raises(ValueError):
        canonicalize("")
    with pytest.raises(ValueError):
        canonicalize("http://example.com\n/bad")


def test_feature_count_and_shape() -> None:
    assert len(feature_names()) >= 50
    X = featurize(["https://google.com", "http://192.0.2.1/login"])
    assert X.shape == (2, len(feature_names()))
    assert X.dtype == np.float32
    assert featurize([]).shape == (0, len(feature_names()))


def test_brand_exact_vs_impersonation_and_combosquat() -> None:
    exact_urls = [
        "microsoft.com",
        "https://www.netflix.com/",
        "https://www.linkedin.com/",
        "https://www.dropbox.com/",
        "https://www.instagram.com/",
        "https://docs.google.com/document/d/1AbCdEf/edit",
    ]
    for u in exact_urls:
        f = _feat_dict(u)
        assert f["brand_is_exact_reg_domain"] == 1.0, f"expected exact brand for {u}"
        assert f["brand_in_subdomain"] == 0.0
        assert f["brand_in_domain_not_exact"] == 0.0

    sub_phish = _feat_dict("paypal.com.account-verify.example-secure.top/login")
    assert sub_phish["brand_is_exact_reg_domain"] == 0.0
    assert sub_phish["brand_in_subdomain"] >= 1.0

    combo_phish = _feat_dict("https://paypal-verify.example.top/signin")
    assert combo_phish["brand_is_exact_reg_domain"] == 0.0
    assert combo_phish["brand_in_subdomain"] >= 1.0

    combo_reg = _feat_dict("https://paypal-verify.com/signin")
    assert combo_reg["brand_is_exact_reg_domain"] == 0.0
    assert combo_reg["brand_in_domain_not_exact"] >= 1.0

    typo = _feat_dict("https://micros0ft.com/login")
    assert typo["brand_is_exact_reg_domain"] == 0.0
    assert typo["typo_brand_distance"] == 1.0


def test_is_shortener_bugfix() -> None:
    for u in ["https://bit.ly/3xYz", "http://tinyurl.com/abc", "https://t.co/xyz", "goo.gl/123"]:
        assert _feat_dict(u)["is_shortener"] == 1.0, f"expected shortener for {u}"
    for u in ["https://github.com/bit", "https://example.com/bit.ly"]:
        assert _feat_dict(u)["is_shortener"] == 0.0


def test_paas_risky_tld_and_structural_flags() -> None:
    f_paas = _feat_dict("https://evil-login.netlify.app/verify.php")
    assert f_paas["is_paas_host"] == 1.0
    assert f_paas["has_suspicious_ext"] == 1.0

    f_ip = _feat_dict("http://192.0.2.10:8080/login/paypal")
    assert f_ip["has_ip"] == 1.0
    assert f_ip["has_port"] == 1.0
    assert f_ip["brand_in_path_not_reg_domain"] >= 1.0

    f_puny = _feat_dict("https://xn--pple-43d.top/login")
    assert f_puny["has_punycode"] == 1.0
    assert f_puny["is_risky_tld"] == 1.0

    f_edu = _feat_dict("https://mansoura.edu.eg/")
    assert f_edu["is_trusted_tld"] == 1.0
    assert f_edu["is_risky_tld"] == 0.0


def test_tld_risk_encoder_smoothing_and_unseen() -> None:
    enc = TLDRiskEncoder(smoothing=10.0)
    tlds = ["top"] * 30 + ["com"] * 30
    y = np.array([1] * 30 + [0] * 30)
    enc.fit(tlds, y)
    out = enc.transform(["top", "com", "unseen_tld"])
    assert out.shape == (3, 2)
    assert out[0, 0] > 0.7  # high phishing rate
    assert out[1, 0] < 0.3  # low phishing rate
    assert abs(out[2, 0] - 0.5) < 1e-6  # unseen falls back to prior
    assert out[2, 1] == 0.0  # unseen log freq is 0


def test_platt_calibration_monotonic_and_bounded() -> None:
    raw = np.array([0.01, 0.25, 0.5, 0.75, 0.99])
    cal = _calibrate(raw, {"a": 1.5, "b": -0.2})
    assert np.all((cal > 0.0) & (cal < 1.0))
    assert np.all(np.diff(cal) > 0.0)


def test_eval_roles_are_disjoint_from_training_roles() -> None:
    p = Path("data/processed/urls_unified.parquet")
    if not p.exists():
        pytest.skip("processed parquet not built locally")
    d = pd.read_parquet(p, columns=["split_role", "registrable_domain"])
    train = d.loc[
        d.split_role.isin(["train_dev", "validation", "calibration", "holdout"]),
        "registrable_domain",
    ]
    evals = d.loc[
        d.split_role.isin(["eval_sealed", "eval_fresh", "eval_tranco"]),
        "registrable_domain",
    ]
    assert not (set(train) & set(evals))


def test_no_duplicate_canonical_urls() -> None:
    p = Path("data/processed/urls_unified.parquet")
    if not p.exists():
        pytest.skip("processed parquet not built locally")
    d = pd.read_parquet(p, columns=["url_canonical"])
    assert not d.duplicated().any()


def test_genuine_brand_homepages_score_legitimate() -> None:
    predictor = load()
    brand_urls = [
        "microsoft.com",
        "https://www.netflix.com/",
        "https://www.linkedin.com/",
        "https://www.dropbox.com/",
        "https://www.instagram.com/",
        "https://docs.google.com/document/d/1AbCdEfGhIjKlMnOpQrStUvWxYz/edit",
        "https://www.google.com/",
    ]
    for u in brand_urls:
        out = predictor.predict(u, mode="balanced")
        assert out["class"] == "legitimate", f"false positive on {u}: {out}"


def test_phishing_sanity_and_reasons_include_attributions() -> None:
    predictor = load()
    out = predictor.predict(
        "paypal.com.account-verify.example-secure.top/login", mode="balanced"
    )
    assert out["class"] == "phishing"
    assert len(out["reasons"]) >= 2
    joined = " | ".join(out["reasons"])
    assert "character pattern" in joined or "lexical driver" in joined or "brand" in joined


def test_serve_eval_parity_within_1e6() -> None:
    bundle_p = Path("results/model_bundle.joblib")
    if not bundle_p.exists():
        pytest.skip("model bundle missing")
    b = joblib.load(bundle_p)
    predictor = load(bundle_p)

    sample = [
        "https://www.google.com/",
        "microsoft.com",
        "https://docs.google.com/document/d/1AbCdEf/edit",
        "paypal.com.account-verify.example-secure.top/login",
        "http://192.0.2.10/login/paypal",
        "https://bit.ly/3xYz",
    ]
    parquet_p = Path("data/processed/urls_unified.parquet")
    if parquet_p.exists():
        d = pd.read_parquet(parquet_p, columns=["url_canonical", "split_role"])
        pool = d.loc[d.split_role.isin(["eval_tranco", "eval_fresh"]), "url_canonical"]
        sample += pool.drop_duplicates().sample(min(20, len(pool)), random_state=42).tolist()

    api_p = np.array([predictor.predict(u)["risk_score"] for u in sample])
    eval_p = np.asarray(score_bundle_batch(b, sample))
    assert np.abs(api_p - eval_p).max() <= 1e-6


def test_invalid_mode_falls_back_to_balanced_and_output_is_explicit() -> None:
    predictor = load()
    normal = predictor.predict("example.com", mode="balanced")
    invalid = predictor.predict("example.com", mode="typo")
    assert invalid["mode"] == "balanced"
    assert invalid["risk_score"] == normal["risk_score"]
    assert "not a real-world probability" in invalid["score_type"]
    assert invalid["class"] == normal["class"]
    assert invalid["disclaimer"]
    assert invalid["reasons"]


def test_eval_score_canonicalizes_before_scoring() -> None:
    bundle_p = Path("results/model_bundle.joblib")
    if not bundle_p.exists():
        pytest.skip("model bundle missing")
    b = joblib.load(bundle_p)
    p = score_bundle_batch(b, ["https://www.google.com/", "google.com"])
    assert abs(float(p[0]) - float(p[1])) <= 1e-6
