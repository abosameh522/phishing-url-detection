FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY pyproject.toml .
COPY src ./src
COPY results/model_bundle.joblib ./results/model_bundle.joblib

RUN pip install --no-cache-dir pandas numpy scikit-learn joblib tldextract fastapi uvicorn pydantic lightgbm \
    && pip install --no-cache-dir --no-deps -e .

EXPOSE 8000
CMD ["uvicorn", "phishing_url_detection.api:app", "--host", "0.0.0.0", "--port", "8000"]
