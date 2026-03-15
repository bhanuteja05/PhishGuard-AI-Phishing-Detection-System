import os
from typing import Dict, Any

import requests


def _get_env(name: str) -> str | None:
    value = os.getenv(name)
    return value.strip() if value else None


def fetch_virustotal(url: str) -> Dict[str, Any]:
    api_key = _get_env("VT_API_KEY")
    if not api_key:
        return {"enabled": False, "reason": "VT_API_KEY not configured"}

    try:
        headers = {"x-apikey": api_key}
        resp = requests.get(
            "https://www.virustotal.com/api/v3/urls",
            headers=headers,
            timeout=10,
        )
        resp.raise_for_status()
    except Exception as exc:  # noqa: BLE001
        return {"enabled": False, "error": str(exc)}

    data = resp.json()
    stats = (
        data.get("data", {})
        .get("attributes", {})
        .get("last_analysis_stats", {})
    )
    return {
        "enabled": True,
        "malicious_votes": stats.get("malicious", 0),
        "suspicious_votes": stats.get("suspicious", 0),
    }


def fetch_openphish(url: str) -> Dict[str, Any]:
    feed_url = _get_env("OPENPHISH_FEED")
    if not feed_url:
        return {"enabled": False, "reason": "OPENPHISH_FEED not configured"}

    try:
        resp = requests.get(feed_url, timeout=10)
        resp.raise_for_status()
        listed = url in resp.text
        return {"enabled": True, "listed": listed}
    except Exception as exc:  # noqa: BLE001
        return {"enabled": False, "error": str(exc)}


def fetch_phishtank(url: str) -> Dict[str, Any]:
    api_key = _get_env("PHISHTANK_API_KEY")
    if not api_key:
        return {"enabled": False, "reason": "PHISHTANK_API_KEY not configured"}

    try:
        resp = requests.post(
            "https://checkurl.phishtank.com/checkurl/",
            data={"url": url, "format": "json", "app_key": api_key},
            timeout=10,
        )
        resp.raise_for_status()
        data = resp.json()
        results = data.get("results", {})
        return {
            "enabled": True,
            "listed": bool(results.get("in_database") and results.get("valid")),
        }
    except Exception as exc:  # noqa: BLE001
        return {"enabled": False, "error": str(exc)}


def fetch_reputation_all(url: str) -> Dict[str, Any]:
    return {
        "virustotal": fetch_virustotal(url),
        "openphish": fetch_openphish(url),
        "phishtank": fetch_phishtank(url),
    }

