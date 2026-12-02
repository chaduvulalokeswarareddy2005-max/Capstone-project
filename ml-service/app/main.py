"""IDSF Isolation Forest service.

Submitted query strings are treated as text features only and are never executed.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from sklearn.ensemble import IsolationForest

MODEL_DIR = Path(os.getenv("MODEL_DIR", "/tmp/idsf-models"))
MODEL_PATH = MODEL_DIR / "isolation_forest.joblib"

app = FastAPI(title="IDSF ML Service", version="0.1.0-phase1")


class TrainRequest(BaseModel):
    samples: list[list[float]] = Field(default_factory=list)
    contamination: float = 0.1


class InferRequest(BaseModel):
    features: list[float]
    query_text: str | None = Field(
        default=None,
        description="Opaque query text used only as metadata; never executed.",
    )


def _synthetic_training_matrix() -> np.ndarray:
    rng = np.random.default_rng(42)
    benign = rng.normal(loc=0.2, scale=0.05, size=(80, 6))
    anomalous = rng.normal(loc=0.8, scale=0.08, size=(20, 6))
    return np.vstack([benign, anomalous])


def _load_model() -> IsolationForest | None:
    if MODEL_PATH.exists():
        return joblib.load(MODEL_PATH)
    return None


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "UP",
        "service": "idsf-ml",
        "modelLoaded": MODEL_PATH.exists(),
        "queryExecution": "disabled",
        "enforcementEnabled": False,
        "algorithm": "IsolationForest",
        "detectionWeight": 0.4,
    }


@app.post("/v1/model/train")
def train(request: TrainRequest) -> dict[str, Any]:
    matrix = np.array(request.samples, dtype=float) if request.samples else _synthetic_training_matrix()
    if matrix.ndim != 2 or matrix.shape[0] < 10:
        raise HTTPException(status_code=400, detail="Need at least 10 numeric feature rows.")
    model = IsolationForest(
        n_estimators=100,
        contamination=request.contamination,
        random_state=42,
    )
    model.fit(matrix)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    return {
        "status": "trained",
        "nSamples": int(matrix.shape[0]),
        "nFeatures": int(matrix.shape[1]),
        "modelPath": str(MODEL_PATH),
        "queryExecution": "disabled",
    }


@app.post("/v1/model/infer")
def infer(request: InferRequest) -> dict[str, Any]:
    model = _load_model()
    if model is None:
        train(TrainRequest())
        model = _load_model()
    assert model is not None
    vector = np.array(request.features, dtype=float).reshape(1, -1)
    expected = int(getattr(model, "n_features_in_", vector.shape[1]))
    if vector.shape[1] != expected:
        raise HTTPException(
            status_code=400,
            detail=f"Expected {expected} features; received {vector.shape[1]}.",
        )
    raw = float(model.decision_function(vector)[0])
    # Map Isolation Forest decision_function (higher = more normal) to 0..1 anomaly.
    anomaly = float(1.0 / (1.0 + np.exp(raw * 5.0)))
    return {
        "anomalyScore": round(min(max(anomaly, 0.0), 1.0), 5),
        "rawDecision": raw,
        "queryTextAnalyzed": bool(request.query_text),
        "queryExecuted": False,
        "modelVersion": "phase1-isolation-forest",
    }
