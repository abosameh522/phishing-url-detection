"""API integration tests for the FastAPI phishing URL predictor."""

from __future__ import annotations

from fastapi.testclient import TestClient

from phishing_url_detection.api import app


def test_predict_endpoint_benign_and_phishing() -> None:
    client = TestClient(app)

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
