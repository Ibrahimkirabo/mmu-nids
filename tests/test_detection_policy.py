#!/usr/bin/env python3
"""Unit tests for shared detection policy (no server required)."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.core.detection_policy import (  # noqa: E402
    classify_traffic,
    signature_score,
)
from app.core.schemas import TrafficSample  # noqa: E402


def test_ddos_syn_flood_classified_as_attack():
    sample = TrafficSample(
        packet_size=60,
        dst_port=443,
        syn_flag=1,
        failed_logins=0,
        connection_rate=500,
    )
    sig, reason = signature_score(sample)
    label, hybrid = classify_traffic(0.05, sig, reason)
    assert sig > 0.3, f"expected signature hit, got {sig} ({reason})"
    assert label in ("attack", "suspicious"), f"got {label} hybrid={hybrid}"


def test_distributed_low_per_source_still_suspicious():
    sample = TrafficSample(
        packet_size=120,
        dst_port=443,
        syn_flag=1,
        failed_logins=0,
        connection_rate=150,
    )
    sig, reason = signature_score(sample)
    label, _ = classify_traffic(0.08, sig, reason)
    assert label in ("attack", "suspicious")


def test_normal_https_stays_benign():
    sample = TrafficSample(
        packet_size=1400,
        dst_port=443,
        syn_flag=0,
        failed_logins=0,
        connection_rate=25,
    )
    sig, reason = signature_score(sample)
    label, _ = classify_traffic(0.05, sig, reason)
    assert label == "benign"


def test_bruteforce_is_attack():
    sample = TrafficSample(
        packet_size=100,
        dst_port=22,
        syn_flag=1,
        failed_logins=8,
        connection_rate=120,
    )
    sig, reason = signature_score(sample)
    label, hybrid = classify_traffic(0.1, sig, reason)
    assert label == "attack", f"got {label} hybrid={hybrid}"


if __name__ == "__main__":
    test_ddos_syn_flood_classified_as_attack()
    test_distributed_low_per_source_still_suspicious()
    test_normal_https_stays_benign()
    test_bruteforce_is_attack()
    print("All detection_policy tests passed.")
