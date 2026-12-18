from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import FastAPI
from pydantic import BaseModel, Field

from .model import URLModel, load

MAX_BATCH_SIZE = 256
VALID_MODES = ("strict", "balanced", "sensitive")

predictor: URLModel | None = None


def _get_predictor() -> URLModel:
    global predictor
    if predictor is None:
        predictor = load()
    return predictor


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _get_predictor()
    yield


app = FastAPI(
    title="Phishing URL Detection API",
    version="4.0.0",
    lifespan=lifespan,
)


class PredictRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    mode: str = "balanced"


class BatchPredictRequest(BaseModel):
    urls: list[Annotated[str, Field(min_length=1, max_length=2048)]] = Field(
        min_length=1, max_length=MAX_BATCH_SIZE
    )
    mode: str = "balanced"


@app.get("/health")
def health() -> dict[str, object]:
    return {
        "status": "ok",
        "model_loaded": predictor is not None,
        "model_version": predictor.bundle.get("version", "4.0.0") if predictor else None,
    }


@app.post("/predict")
def predict(req: PredictRequest) -> dict[str, object]:
    model = _get_predictor()
    mode = req.mode if req.mode in VALID_MODES else "balanced"
    try:
        return model.predict(req.url, mode)
    except ValueError as exc:
        return {
            "error": str(exc),
            "class": "unknown",
            "model_version": model.bundle.get("version", "4.0.0"),
        }


@app.post("/predict/batch")
def predict_batch(req: BatchPredictRequest) -> dict[str, object]:
    model = _get_predictor()
    mode = req.mode if req.mode in VALID_MODES else "balanced"
    results = model.predict_batch(req.urls, mode)
    return {
        "count": len(results),
        "mode": mode,
        "results": results,
    }
