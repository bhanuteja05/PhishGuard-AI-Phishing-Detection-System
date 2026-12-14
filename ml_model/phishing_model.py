from pathlib import Path
from typing import Dict, Any, List

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "phishing_model.pkl"

FEATURE_COLUMNS = [
    "url_length",
    "num_dots",
    "num_hyphens",
    "num_subdomains",
    "has_https",
    "has_at_symbol",
    "is_ip",
    "has_punycode",
    "has_risky_tld",
    "hostname_entropy",
    "domain_age_days",
    "keyword_count",
]


def featurize_from_extracted(features: Dict[str, Any]) -> List[float]:
    domain_age_days = float(features.get("domain_age_days", -1))
    if domain_age_days < 0:
        domain_age_days = 0.0

    return [
        float(features.get("url_length", 0)),
        float(features.get("num_dots", 0)),
        float(features.get("num_hyphens", 0)),
        float(features.get("num_subdomains", 0)),
        1.0 if features.get("has_https") else 0.0,
        1.0 if features.get("has_at_symbol") else 0.0,
        1.0 if features.get("is_ip") else 0.0,
        1.0 if features.get("has_punycode") else 0.0,
        1.0 if features.get("has_risky_tld") else 0.0,
        float(features.get("hostname_entropy", 0.0)),
        domain_age_days,
        float(features.get("keyword_count", 0)),
    ]


def load_model():
    import joblib

    if not MODEL_PATH.exists():
        raise RuntimeError(
            f"Trained model not found at {MODEL_PATH}. "
            "Run ml_model/train_model.py to generate it."
        )
    return joblib.load(MODEL_PATH)
