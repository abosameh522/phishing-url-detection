"""Streamlit defensive triage UI for leakage-resistant URL-only phishing detection."""
from __future__ import annotations

import pandas as pd
import streamlit as st

from phishing_url_detection.model import MAX_URL_LENGTH, load

st.set_page_config(
    page_title="Phishing URL Triage",
    page_icon="🛡️",
    layout="wide",
)


@st.cache_resource
def get_model():
    return load()


st.title("Phishing URL Detection — Lexical Triage Console")
st.caption(
    "Domain-disjoint calibrated stacking classifier (60 lexical/brand/TLD features + multi-view TF-IDF + "
    "LightGBM/HistGradientBoosting + TreeSHAP). Inspects URL strings only — never fetches or resolves hosts."
)

mode = st.sidebar.selectbox(
    "Operating Point",
    options=["balanced", "strict", "sensitive"],
    index=0,
    help=(
        "balanced (~1% calibration FPR), strict (~0.1% calibration FPR), "
        "or sensitive (~5% calibration FPR)."
    ),
)

model = get_model()
thresholds = model.bundle.get("thresholds", {})
if thresholds:
    st.sidebar.markdown("### Calibrated Thresholds")
    for k in ("strict", "balanced", "sensitive"):
        if k in thresholds:
            st.sidebar.write(f"- `{k}`: `{float(thresholds[k]):.4f}`")
st.sidebar.caption(f"Model bundle: `{model.version}`")

tab_single, tab_batch = st.tabs(["Single URL Inspection", "Batch URL Triage"])

with tab_single:
    url = st.text_input(
        "URL to inspect (never requested or resolved)",
        placeholder="https://www.microsoft.com/en-us/microsoft-365",
        max_chars=MAX_URL_LENGTH,
    )
    if st.button("Inspect URL", type="primary") and url.strip():
        try:
            result = model.predict(url, mode=mode)
            verdict = result["class"].upper()
            col1, col2, col3 = st.columns(3)
            col1.metric("Verdict", verdict)
            col2.metric("Calibrated Risk Score", f"{result['risk_score']:.2%}")
            col3.metric(f"Threshold ({result['mode']})", f"{result['threshold']:.4f}")

            st.markdown(f"**Canonical URL:** `{result['canonical_url']}`")
            st.markdown("**Top Lexical & TreeSHAP Attributions:**")
            for reason in result["reasons"]:
                st.markdown(f"- {reason}")
            st.caption(f"{result['score_type']} — {result['disclaimer']}")
        except ValueError as exc:
            st.error(str(exc))

with tab_batch:
    raw_lines = st.text_area(
        "Paste up to 256 URLs (one per line)",
        height=180,
        placeholder="https://docs.google.com/\nhttp://paypal-login-verify-account.tk/signin",
    )
    if st.button("Score Batch") and raw_lines.strip():
        urls = [line.strip() for line in raw_lines.splitlines() if line.strip()][:256]
        rows: list[dict[str, object]] = []
        for item in urls:
            try:
                res = model.predict(item, mode=mode)
                rows.append(
                    {
                        "input_url": item,
                        "canonical_url": res["canonical_url"],
                        "verdict": res["class"],
                        "risk_score": round(float(res["risk_score"]), 4),
                        "threshold": round(float(res["threshold"]), 4),
                        "top_reason": res["reasons"][0] if res["reasons"] else "",
                    }
                )
            except ValueError as exc:
                rows.append(
                    {
                        "input_url": item,
                        "canonical_url": "",
                        "verdict": "invalid",
                        "risk_score": None,
                        "threshold": None,
                        "top_reason": str(exc),
                    }
                )
        df = pd.DataFrame(rows)
        st.dataframe(df, use_container_width=True)
        st.download_button(
            "Download Batch Triage CSV",
            data=df.to_csv(index=False).encode("utf-8"),
            file_name="phishing_url_triage.csv",
            mime="text/csv",
        )
