"""
HoneyBot-IoT — ML inference microservice (Module 8, FR-AI-05, WBS 10.6).

    uvicorn ml.service:app --port 5100            (the `ml_api` container)

    GET  /health            model loaded? version
    GET  /model             features, classes, thresholds, evaluation results
    POST /classify          {"sessions": [{feature: value, ...}]}  ->  class, confidence, anomaly
    POST /forecast          {"series": [hourly counts], "last_hour": 0-23}  ->  next hours
    POST /reload            re-read the model files (after `python -m ml.train`)

Internal only (backnet); the dashboard reads results through the main API.
"""

import os
import sys
import time
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI, HTTPException            # noqa: E402
from pydantic import BaseModel                         # noqa: E402

from ml.model import MODEL_DIR, Models                 # noqa: E402

app = FastAPI(title="HoneyBot-IoT ML API", docs_url=None, redoc_url=None)
_lock = threading.Lock()
_state = {"models": None, "error": None}


def models():
    with _lock:
        if _state["models"] is None:
            try:
                _state["models"], _state["error"] = Models(MODEL_DIR), None
            except Exception as e:                     # no model trained yet
                _state["error"] = f"{type(e).__name__}: {e}"
        return _state["models"]


class Batch(BaseModel):
    sessions: list[dict]


class Series(BaseModel):
    series: list[float]
    last_hour: int = 0


@app.get("/health")
def health():
    m = models()
    return {"status": "ok" if m else "no_model", "version": m.version if m else None, "error": _state["error"]}


@app.get("/model")
def model_info():
    m = models()
    if not m:
        raise HTTPException(503, _state["error"] or "no model")
    return {k: v for k, v in m.meta.items() if k != "anomaly_features_idx"}


@app.post("/classify")
def classify(b: Batch):
    m = models()
    if not m:
        raise HTTPException(503, _state["error"] or "no model")
    if len(b.sessions) > 500:
        raise HTTPException(413, "at most 500 sessions per request")
    t0 = time.perf_counter()
    out = m.classify(b.sessions)
    return {"results": out, "ms": round((time.perf_counter() - t0) * 1000, 2), "version": m.version}


@app.post("/forecast")
def forecast(s: Series):
    m = models()
    if not m or m.forecaster is None:
        raise HTTPException(503, "no forecaster")
    return {"forecast": m.forecast(s.series, s.last_hour % 24), "horizon_hours": int(m.forecaster.meta["horizon"])}


@app.post("/reload")
def reload():
    with _lock:
        _state["models"] = None
    return health()
