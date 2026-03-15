from pathlib import Path
from typing import Dict, Any, List

import joblib

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "phishing_model.pkl"


def featurize_from_extracted(features: Dict[str, Any]) -> List[float]:
    url_length = float(features.get("url_length", 0))
    num_dots = float(features.get("num_dots", 0))
    num_hyphens = float(features.get("num_hyphens", 0))
    has_https = 1.0 if features.get("has_https") else 0.0
    has_at_symbol = 1.0 if features.get("has_at_symbol") else 0.0
    is_ip = 1.0 if features.get("is_ip") else 0.0
    domain_age_days = float(features.get("domain_age_days", -1))
    if domain_age_days < 0:
        domain_age_days = 0.0
    keyword_count = float(features.get("keyword_count", 0))

    return [
        url_length,
        num_dots,
        num_hyphens,
        has_https,
        has_at_symbol,
        is_ip,
        domain_age_days,
        keyword_count,
    ]


def load_model():
    if not MODEL_PATH.exists():
        raise RuntimeError(
            f"Trained model not found at {MODEL_PATH}. "
            "Run ml_model/train_model.py to generate it."
        )
    return joblib.load(MODEL_PATH)

