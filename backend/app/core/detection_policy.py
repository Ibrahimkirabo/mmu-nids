"""
Shared hybrid detection policy: signatures + ML scoring + classification.

Tuned to minimize false negatives on floods, scans, and brute-force patterns.
"""

from __future__ import annotations

from typing import Literal, Tuple

from .schemas import TrafficSample

Classification = Literal["benign", "suspicious", "attack"]

# Web / flood-facing ports
_WEB_PORTS = {80, 443, 8080, 8443, 8000, 8888}
_AMPLIFICATION_PORTS = {53, 123, 19, 1900, 11211}
_RISKY_PORTS = {21, 23, 445, 3389, 135, 139, 1433, 3306, 5900}


def hybrid_score(ml_score: float, sig_score: float) -> float:
    return min(1.0, 0.55 * ml_score + 0.45 * sig_score)


def signature_score(sample: TrafficSample) -> tuple[float, str]:
    """Rule-based score; any non-trivial hit should contribute to alerting."""
    score = 0.0
    reasons: list[str] = []

    port = sample.dst_port
    rate = sample.connection_rate
    syn = sample.syn_flag == 1
    small_pkt = sample.packet_size <= 120

    if port in _RISKY_PORTS and syn:
        score += 0.30
        reasons.append(f"risky_port_{port}")
    if port in _RISKY_PORTS:
        score += 0.12
        reasons.append(f"risky_service_{port}")

    if sample.failed_logins >= 3:
        score += 0.22
        reasons.append("bruteforce_pattern")
    if sample.failed_logins >= 5:
        score += 0.12
        reasons.append("bruteforce_escalation")

    if rate >= 50:
        score += 0.12
        reasons.append("elevated_connection_rate")
    if rate >= 150:
        score += 0.18
        reasons.append("high_connection_rate")
    if rate >= 400:
        score += 0.15
        reasons.append("very_high_connection_rate")

    if syn and rate >= 40:
        score += 0.18
        reasons.append("syn_flood_pattern")
    if syn and small_pkt:
        score += 0.14
        reasons.append("small_packet_syn")
    if syn and port in _WEB_PORTS and rate >= 30:
        score += 0.16
        reasons.append("web_syn_flood")

    if port in _WEB_PORTS and rate >= 80:
        score += 0.12
        reasons.append("web_target_high_rate")
    if port in _AMPLIFICATION_PORTS and rate >= 60:
        score += 0.18
        reasons.append("amplification_pattern")

    if sample.packet_size >= 1400 and rate >= 100:
        score += 0.10
        reasons.append("large_packet_flood")

    return min(score, 0.98), ",".join(reasons) if reasons else "no_signature_hit"


def classify_traffic(ml_score: float, sig_score: float, sig_reason: str) -> Tuple[Classification, float]:
    """
    Map ML + signature scores to classification.

    Policy: any signature hit is at least suspicious; stronger signals are attacks.
    """
    h = hybrid_score(ml_score, sig_score)
    has_sig = sig_reason != "no_signature_hit"

    if has_sig and (sig_score >= 0.35 or h >= 0.28):
        return "attack", h
    if has_sig and sig_score >= 0.18:
        return "attack", h
    if h >= 0.32 or (has_sig and h >= 0.15):
        return "attack", h
    if has_sig or h >= 0.10 or ml_score >= 0.20:
        return "suspicious", h
    if h >= 0.04:
        return "suspicious", h
    return "benign", h


def severity_from_score(hybrid: float, classification: Classification) -> str:
    if classification == "benign":
        return "low"
    if hybrid >= 0.85 or (classification == "attack" and hybrid >= 0.55):
        return "critical"
    if hybrid >= 0.55 or classification == "attack":
        return "high"
    if hybrid >= 0.25:
        return "medium"
    return "low"


def human_reason(
    sample: TrafficSample,
    sig_reason: str,
    ml_score: float,
    use_nsl_kdd_model: bool,
) -> str:
    parts: list[str] = []
    signatures = [s.strip() for s in sig_reason.split(",") if s.strip() and s.strip() != "no_signature_hit"]

    reason_map = {
        "bruteforce_pattern": "Multiple failed authentication attempts suggest brute-force behavior.",
        "bruteforce_escalation": "Sustained authentication failures indicate an active brute-force attempt.",
        "elevated_connection_rate": "Connection rate exceeds typical baseline for this service.",
        "high_connection_rate": "Connection rate is unusually high for normal user traffic.",
        "very_high_connection_rate": "Very high connection rate consistent with flooding or DDoS.",
        "syn_flood_pattern": "High SYN rate suggests a SYN flood or connection exhaustion attempt.",
        "small_packet_syn": "Small SYN packets are consistent with stealth or flood tooling.",
        "web_syn_flood": "SYN traffic targeting web ports at high rate may indicate HTTP/HTTPS flooding.",
        "web_target_high_rate": "High request rate to a web service may indicate application-layer DDoS.",
        "amplification_pattern": "Traffic pattern may indicate UDP/DNS amplification abuse.",
        "large_packet_flood": "Large packets at high rate may indicate a volumetric flood.",
    }

    for item in signatures:
        if item in reason_map:
            parts.append(reason_map[item])
        elif item.startswith("risky_port_"):
            port = item.replace("risky_port_", "")
            parts.append(f"Detected SYN traffic targeting high-risk port {port}.")
        elif item.startswith("risky_service_"):
            port = item.replace("risky_service_", "")
            parts.append(f"Connection involves commonly abused service port {port}.")

    if not parts:
        parts.append("Traffic pattern appears atypical based on model analysis.")

    model_name = "NSL-KDD model" if use_nsl_kdd_model else "seed model"
    parts.append(f"{model_name} confidence score: {ml_score:.2f}.")
    return " ".join(parts)
