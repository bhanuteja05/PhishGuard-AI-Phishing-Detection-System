from fastapi.testclient import TestClient

from backend.api_integrations import encode_virustotal_url_id
from backend.app import _REQUEST_BUCKETS, app
from backend.threat_scoring import compute_threat_score
from backend.url_analyzer import _is_non_public_host, apply_heuristics, extract_url_features
from ml_model.phishing_model import FEATURE_COLUMNS, featurize_from_extracted


def test_virustotal_url_id_matches_v3_base64url_spec() -> None:
    assert encode_virustotal_url_id("https://example.com/") == "aHR0cHM6Ly9leGFtcGxlLmNvbS8"


def test_ssrf_guard_identifies_loopback_and_metadata_ips() -> None:
    assert _is_non_public_host("127.0.0.1") is True
    assert _is_non_public_host("169.254.169.254") is True
    assert _is_non_public_host("10.0.0.5") is True
    assert _is_non_public_host("localhost") is True
    assert _is_non_public_host("docs.python.org") is False


def test_url_analyzer_and_12_feature_vector(monkeypatch) -> None:
    monkeypatch.setenv("PHISHGUARD_OFFLINE", "1")
    phish_url = "http://xn--paypa1-secure-login.tk/webscr/verify@account?id=12345678901234567890"
    features = extract_url_features(phish_url)
    assert features["has_punycode"] is True
    assert features["has_risky_tld"] is True
    assert features["has_at_symbol"] is True
    assert features["keyword_count"] >= 3

    vec = featurize_from_extracted(features)
    assert len(vec) == len(FEATURE_COLUMNS) == 12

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


def test_fastapi_endpoints_batch_stats_and_security_headers(tmp_path, monkeypatch) -> None:
    _REQUEST_BUCKETS.clear()
    db_file = tmp_path / "test_phishguard.db"
    monkeypatch.setenv("PHISHGUARD_DB_PATH", str(db_file))
    monkeypatch.setenv("PHISHGUARD_OFFLINE", "1")

    with TestClient(app) as client:
        dashboard = client.get("/")
        assert dashboard.status_code == 200
        assert "PhishGuard" in dashboard.text
        assert dashboard.headers["x-content-type-options"] == "nosniff"
        assert dashboard.headers["x-frame-options"] == "DENY"

        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        batch = client.post(
            "/scan-batch",
            json={
                "urls": [
                    "https://docs.python.org/3/",
                    "http://192.0.2.1/login-verify-banking-update-confirm@portal/webscr",
                ]
            },
        )
        assert batch.status_code == 200
        items = batch.json()
        assert len(items) == 2
        assert items[0]["classification"] == "SAFE"
        assert items[1]["classification"] in {"SUSPICIOUS", "PHISHING"}

        stats_resp = client.get("/stats")
        assert stats_resp.status_code == 200
        assert stats_resp.json()["total_scans"] == 2

        history = client.get("/scan-history?limit=10")
        assert history.status_code == 200
        assert len(history.json()) == 2


def test_rate_limiter_enforces_429(tmp_path, monkeypatch) -> None:
    _REQUEST_BUCKETS.clear()
    monkeypatch.setenv("PHISHGUARD_DB_PATH", str(tmp_path / "rl.db"))
    monkeypatch.setenv("PHISHGUARD_OFFLINE", "1")
    monkeypatch.setenv("PHISHGUARD_RATE_LIMIT", "2")

    with TestClient(app) as client:
        assert client.post("/scan-url", json={"url": "https://example.org"}).status_code == 200
        assert client.post("/scan-url", json={"url": "https://example.com"}).status_code == 200
        blocked = client.post("/scan-url", json={"url": "https://example.net"})
        assert blocked.status_code == 429
