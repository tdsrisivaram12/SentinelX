"""Example for Member 1 (backend): expose the ML engine through FastAPI.

Run from the project root (PowerShell):
    pip install fastapi uvicorn
    uvicorn examples.fastapi_integration:app --reload --port 8001
"""
from typing import List

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from sentinelx_ml import ModelNotFoundError, model_info, predict_batch, predict_url

app = FastAPI(title="SentinelX ML engine (example)")


class UrlRequest(BaseModel):
    url: str = Field(..., max_length=2048)


class BatchRequest(BaseModel):
    urls: List[str] = Field(..., max_length=100)


@app.post("/ml/predict")
def predict(req: UrlRequest):
    try:
        return predict_url(req.url)
    except ModelNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@app.post("/ml/predict-batch")
def predict_many(req: BatchRequest):
    try:
        return predict_batch(req.urls)
    except ModelNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@app.get("/ml/model")
def info():
    meta = model_info()
    # Don't leak the full feature list / importances unless you want to.
    return {k: meta[k] for k in ("model_version", "model_mode", "trained_at", "n_samples", "classes")}
