"""Inference boundary. Training and model-specific loading stay outside this service."""
from dataclasses import dataclass
import os
from pathlib import Path
from typing import Any, Protocol


@dataclass(frozen=True)
class Prediction:
    available: bool
    model_version: str | None
    label: str | None = None
    probability: float | None = None
    message: str | None = None


class Predictor(Protocol):
    def predict(self, features: dict[str, Any]) -> Prediction: ...


class UnavailablePredictor:
    """Safe default until a separately validated inference adapter is configured."""

    def predict(self, features: dict[str, Any]) -> Prediction:
        del features
        model_path = os.getenv("MODEL_PATH", "").strip()
        version = os.getenv("MODEL_VERSION", "").strip() or None
        if model_path and not Path(model_path).is_file():
            reason = "Configured ML model file was not found."
        else:
            reason = "ML model inference is currently unavailable"
        return Prediction(available=False, model_version=version, message=reason)


def get_predictor() -> Predictor:
    """Return the inference interface; never infer based on the presence of a file alone."""
    return UnavailablePredictor()


def prediction_payload(features: dict[str, Any]) -> dict[str, Any]:
    prediction = get_predictor().predict(features)
    return {
        "available": prediction.available,
        "model_version": prediction.model_version,
        "label": prediction.label,
        "probability": prediction.probability,
        "message": prediction.message,
    }
