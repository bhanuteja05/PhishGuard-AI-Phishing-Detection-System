from typing import Dict, Any, Tuple

from ml_model.phishing_model import load_model, featurize_from_extracted


_model = None


def _get_model():
    global _model
    if _model is None:
        _model = load_model()
    return _model


def predict_url(features: Dict[str, Any]) -> Tuple[str, float]:
    model = _get_model()
    X = featurize_from_extracted(features)
    proba = model.predict_proba([X])[0]
    phishing_proba = float(proba[1])
    if phishing_proba >= 0.7:
        label = "PHISHING"
    elif phishing_proba >= 0.4:
        label = "SUSPICIOUS"
    else:
        label = "SAFE"
    return label, phishing_proba

