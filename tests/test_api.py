"""API integration tests for the FastAPI phishing URL predictor."""
from __future__ import annotations

from fastapi.testclient import TestClient

from phishing_url_detection.api import MAX_BATCH_SIZE, app


def test_health_endpoint() -> None:
    with TestClient(app) as client:
        res = client.get("/health")
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "ok"
        assert body["model_loaded"] is True


def test_predict_endpoint_benign_and_phishing() -> None:
    with TestClient(app) as client:
        res_ok = client.post("/predict", json={"url": "https://www.google.com/"})
        assert res_ok.status_code == 200
        body_ok = res_ok.json()
        assert body_ok["class"] == "legitimate"
        assert 0.0 <= body_ok["risk_score"] <= 1.0

        res_phish = client.post(
            "/predict", json={"url": "paypal.com.account-verify.example-secure.top/login"}
        )
        assert res_phish.status_code == 200
        body_phish = res_phish.json()
        assert body_phish["class"] == "phishing"
        assert body_phish["risk_score"] > body_ok["risk_score"]
        assert len(body_phish["reasons"]) >= 1


def test_predict_endpoint_invalid_url_and_mode_fallback() -> None:
    with TestClient(app) as client:
        res_bad = client.post("/predict", json={"url": "   ", "mode": "unknown_mode"})
        assert res_bad.status_code == 200
        body_bad = res_bad.json()
        assert body_bad["class"] == "unknown"
        assert "error" in body_bad


def test_predict_batch_endpoint_mixed_urls() -> None:
    with TestClient(app) as client:
        urls = [
            "https://www.microsoft.com/",
            "https://www.netflix.com/",
            "paypal.com.account-verify.example-secure.top/login",
            "   ",  # invalid URL handled gracefully per-item
        ]
        res = client.post("/predict/batch", json={"urls": urls, "mode": "balanced"})
        assert res.status_code == 200
        body = res.json()
        assert body["count"] == 4
        assert body["mode"] == "balanced"
        results = body["results"]
        assert results[0]["class"] == "legitimate"
        assert results[1]["class"] == "legitimate"
        assert results[2]["class"] == "phishing"
        assert results[3]["class"] == "unknown"
        assert "error" in results[3]


def test_predict_batch_validation_errors() -> None:
    with TestClient(app) as client:
        res_empty = client.post("/predict/batch", json={"urls": []})
        assert res_empty.status_code == 422

        res_too_many = client.post(
            "/predict/batch",
            json={"urls": ["https://example.com"] * (MAX_BATCH_SIZE + 1)},
        )
        assert res_too_many.status_code == 422
