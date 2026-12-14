import math
from typing import Dict, Any, Tuple

try:
    from ml_model.phishing_model import load_model, featurize_from_extracted
except ImportError:  # pragma: no cover - fallback when sklearn/joblib are absent
    load_model = None
    featurize_from_extracted = None

_model = None
_model_load_failed = False


def _get_model():
    global _model, _model_load_failed
    if _model is None and not _model_load_failed:
        if load_model is None:
            _model_load_failed = True
            return None
        try:
            _model = load_model()
        except Exception:  # noqa: BLE001
            _model_load_failed = True
            return None
    return _model


def _heuristic_ml_fallback(features: Dict[str, Any]) -> float:
    """Deterministic logistic fallback when scikit-learn runtime is unavailable."""
    z = -2.2
    if features.get("url_length", 0) > 65:
        z += 1.4
    if features.get("num_dots", 0) >= 4:
        z += 0.9
    if features.get("num_hyphens", 0) >= 3:
        z += 0.8
    if not features.get("has_https", True):
        z += 0.9
    if features.get("has_at_symbol"):
        z += 1.2
    if features.get("is_ip"):
        z += 1.8
    if features.get("keyword_count", 0) > 0:
        z += min(0.6 * features["keyword_count"], 1.8)
    return round(1.0 / (1.0 + math.exp(-z)), 4)


def predict_url(features: Dict[str, Any]) -> Tuple[str, float]:
    model = _get_model()
    if model is not None and featurize_from_extracted is not None:
        X = featurize_from_extracted(features)
        proba = model.predict_proba([X])[0]
        phishing_proba = float(proba[1])
    else:
        phishing_proba = _heuristic_ml_fallback(features)

    if phishing_proba >= 0.7:
        label = "PHISHING"
    elif phishing_proba >= 0.4:
        label = "SUSPICIOUS"
    else:
        label = "SAFE"
    return label, phishing_proba
