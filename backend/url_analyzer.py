import ipaddress
import math
import os
import re
import socket
import ssl
from collections import Counter
from datetime import datetime, timezone
from typing import Dict, Any
from urllib.parse import urlparse

try:
    import whois  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - optional runtime lookup
    whois = None


SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "update",
    "secure",
    "account",
    "banking",
    "confirm",
    "webscr",
    "wallet",
    "signin",
]

RISKY_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".zip", ".click"}


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _network_checks_enabled() -> bool:
    return os.getenv("PHISHGUARD_OFFLINE", "").strip().lower() not in {"1", "true", "yes"}


def _is_non_public_host(hostname: str) -> bool:
    """Prevent SSRF by blocking outbound WHOIS/TLS probes to localhost, loopback, link-local, or private IPs."""
    if not hostname:
        return True
    if hostname in {"localhost", "metadata.google.internal"} or hostname.endswith(".local"):
        return True
    try:
        ip_obj = ipaddress.ip_address(hostname)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


def _get_domain_age_days(domain: str) -> int:
    if whois is None or not _network_checks_enabled() or _is_non_public_host(domain):
        return -1
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if not creation_date:
            return -1
        if creation_date.tzinfo is None:
            creation_date = creation_date.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - creation_date).days
    except Exception:  # noqa: BLE001
        return -1


def _has_ssl_certificate(hostname: str) -> bool:
    if not _network_checks_enabled() or _is_non_public_host(hostname):
        return False if _is_non_public_host(hostname) else True
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=3) as sock:
            with context.wrap_socket(sock, server_hostname=hostname):
                return True
    except Exception:  # noqa: BLE001
        return False


def extract_url_features(url: str) -> Dict[str, Any]:
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()

    is_ip = bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", hostname))
    url_length = len(url)
    num_dots = url.count(".")
    num_hyphens = url.count("-")
    num_subdomains = max(hostname.count(".") - 1, 0) if hostname else 0
    has_https = parsed.scheme == "https"
    has_at_symbol = "@" in url
    has_punycode = "xn--" in hostname
    has_risky_tld = any(hostname.endswith(tld) for tld in RISKY_TLDS)
    hostname_entropy = round(_shannon_entropy(hostname), 3)

    keyword_hits = [
        kw for kw in SUSPICIOUS_KEYWORDS if kw.lower() in url.lower()
    ]

    domain_age_days = _get_domain_age_days(hostname) if not is_ip else -1
    has_ssl = _has_ssl_certificate(hostname) if not is_ip and has_https else False
    is_internal_target = _is_non_public_host(hostname)

    return {
        "url": url,
        "hostname": hostname,
        "is_ip": is_ip,
        "is_internal_target": is_internal_target,
        "url_length": url_length,
        "num_dots": num_dots,
        "num_hyphens": num_hyphens,
        "num_subdomains": num_subdomains,
        "has_https": has_https,
        "has_at_symbol": has_at_symbol,
        "has_punycode": has_punycode,
        "has_risky_tld": has_risky_tld,
        "hostname_entropy": hostname_entropy,
        "keyword_count": len(keyword_hits),
        "keyword_hits": keyword_hits,
        "domain_age_days": domain_age_days,
        "has_ssl": has_ssl,
    }


def apply_heuristics(features: Dict[str, Any]) -> Dict[str, Any]:
    score = 0
    reasons = []

    if features["url_length"] > 75:
        score += 20
        reasons.append("Very long URL")
    elif features["url_length"] > 54:
        score += 10
        reasons.append("Long URL")

    if features["is_ip"]:
        score += 25
        reasons.append("URL uses raw IP address")

    if features["num_subdomains"] >= 3:
        score += 15
        reasons.append("Many nested subdomains")

    if features["num_hyphens"] >= 3:
        score += 10
        reasons.append("Multiple hyphens in URL")

    if features["has_at_symbol"]:
        score += 10
        reasons.append("URL contains '@' symbol")

    if features.get("has_punycode"):
        score += 20
        reasons.append("IDN punycode ('xn--') homograph indicator")

    if features.get("has_risky_tld"):
        score += 15
        reasons.append("High-abuse TLD detected")

    if features.get("hostname_entropy", 0.0) >= 3.8:
        score += 10
        reasons.append("High hostname lexical entropy")

    if not features["has_https"]:
        score += 10
        reasons.append("Connection is not using HTTPS")

    if features["keyword_count"] > 0:
        score += min(features["keyword_count"] * 5, 20)
        reasons.append("Suspicious keywords in URL")

    age_days = features["domain_age_days"]
    if age_days != -1 and age_days < 30:
        score += 20
        reasons.append("Very young domain")
    elif age_days != -1 and age_days < 180:
        score += 10
        reasons.append("Young domain")

    if features["has_https"] and not features["has_ssl"]:
        score += 10
        reasons.append("HTTPS claimed but SSL check failed")

    score = max(0, min(score, 100))

    if score >= 65:
        heuristic_label = "PHISHING"
    elif score >= 35:
        heuristic_label = "SUSPICIOUS"
    else:
        heuristic_label = "SAFE"

    return {
        "heuristic_score": score,
        "heuristic_label": heuristic_label,
        "reasons": reasons,
    }
