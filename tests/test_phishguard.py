import os
from fastapi.testclient import TestClient

from backend.api_integrations import encode_virustotal_url_id
from backend.app import app
from backend.threat_scoring import compute_threat_score
from backend.url_analyzer import apply_heuristics, extract_url_features


def test_virustotal_url_id_matches_v3_base64url_spec() -> None:
    # VirusTotal v3 requires base64url without trailing '=' padding
    assert encode_virustotal_url_id("https://example.com/") == "aHR0cHM6Ly9leGFtcGxlLmNvbS8"


def test_url_analyzer_flags_punycode_ip_and_risky_tld(monkeypatch) -> None:
    monkeypatch.setenv("PHISHGUARD_OFFLINE", "1")
    phish_url = "http://xn--paypa1-secure-login.tk/webscr/verify@account?id=12345678901234567890"
    features = extract_url_features(phish_url)
    assert features["has_punycode"] is True
    assert features["has_risky_tld"] is True
    assert features["has_at_symbol"] is True
    assert features["keyword_count"] >= 3

    heur = apply_heuristics(features)
    assert heur["heuristic_label"] == "PHISHING"
    assert heur["heuristic_score"] >= 65


def test_threat_scoring_fusion_bounds_and_classification() -> None:
    score, label = compute_threat_score(
        heuristics={"heuristic_score": 85},
        ml_label="PHISHING",
        ml_proba=0.95,
        reputation={"openphish": {"listed": True}},
    )
    assert 0 <= score <= 100
    assert label == "PHISHING"

    safe_score, safe_label = compute_threat_score(
        heuristics={"heuristic_score": 0},
        ml_label="SAFE",
        ml_proba=0.05,
        reputation={},
    )
    assert safe_score < 40
    assert safe_label == "SAFE"


def test_fastapi_endpoints_end_to_end(tmp_path, monkeypatch) -> None:
    db_file = tmp_path / "test_phishguard.db"
    monkeypatch.setenv("PHISHGUARD_DB_PATH", str(db_file))
    monkeypatch.setenv("PHISHGUARD_OFFLINE", "1")

    with TestClient(app) as client:
        dashboard = client.get("/")
        assert dashboard.status_code == 200
        assert "PhishGuard" in dashboard.text

        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        safe_resp = client.post("/scan-url", json={"url": "https://docs.python.org/3/"})
        assert safe_resp.status_code == 200
        assert safe_resp.json()["classification"] == "SAFE"

        phish_resp = client.post(
            "/analyze",
            json={"url": "http://192.0.2.1/login-verify-banking-update-confirm@portal/webscr"},
        )
        assert phish_resp.status_code == 200
        assert phish_resp.json()["threat_score"] >= 40
        assert phish_resp.json()["classification"] in {"SUSPICIOUS", "PHISHING"}

        history = client.get("/scan-history?limit=10")
        assert history.status_code == 200
        assert len(history.json()) == 2
