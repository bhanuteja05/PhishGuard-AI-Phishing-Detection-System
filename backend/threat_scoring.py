from typing import Dict, Any, Tuple


def _score_ml_component(label: str, proba: float) -> int:
    if label == "PHISHING":
        return int(60 + 40 * proba)
    if label == "SUSPICIOUS":
        return int(30 + 40 * proba)
    return int(10 * (1 - proba))


def _score_reputation(reputation: Dict[str, Any]) -> int:
    score = 0

    vt = reputation.get("virustotal") or {}
    vt_mal = vt.get("malicious_votes", 0)
    vt_susp = vt.get("suspicious_votes", 0)
    score += min(vt_mal * 10 + vt_susp * 5, 40)

    if reputation.get("openphish", {}).get("listed"):
        score += 40
    if reputation.get("phishtank", {}).get("listed"):
        score += 40

    return max(0, min(score, 100))


def compute_threat_score(
    heuristics: Dict[str, Any],
    ml_label: str,
    ml_proba: float,
    reputation: Dict[str, Any],
) -> Tuple[int, str]:
    heuristic_score = heuristics.get("heuristic_score", 0)
    ml_score = _score_ml_component(ml_label, ml_proba)
    reputation_score = _score_reputation(reputation)

    final_score = int(
        0.4 * heuristic_score + 0.4 * ml_score + 0.2 * reputation_score
    )
    final_score = max(0, min(final_score, 100))

    if final_score >= 70:
        classification = "PHISHING"
    elif final_score >= 40:
        classification = "SUSPICIOUS"
    else:
        classification = "SAFE"

    return final_score, classification

