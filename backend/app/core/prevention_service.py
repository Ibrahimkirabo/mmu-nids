#!/usr/bin/env python3
"""
Intrusion prevention (policy layer): blocklisted sources skip live analysis.

On passive SPAN taps this does not stop real traffic; it suppresses sensor-side
processing and records actions. Signature rules with action drop/reject add
sources when prevention is enabled. Optional auto-block applies to high-severity
attack alerts.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

logger = logging.getLogger(__name__)

Severity = Literal["low", "medium", "high", "critical"]
_CLASSIFICATION_ATTACK = "attack"
_SEVERITY_ORDER: dict[str, int] = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalize_severity(s: str) -> Severity:
    v = (s or "medium").lower()
    if v not in _SEVERITY_ORDER:
        return "medium"
    return v  # type: ignore[return-value]


@dataclass
class BlockEntry:
    reason: str
    added_at: str
    trigger: Literal["manual", "rule", "auto"]


@dataclass
class PreventionState:
    enabled: bool = False
    suppress_analysis_for_blocked: bool = True
    auto_block_enabled: bool = False
    auto_block_min_severity: Severity = "high"
    auto_block_attack_only: bool = True
    blocked: dict[str, BlockEntry] = field(default_factory=dict)
    suppressed_packets_session: int = 0

    def to_json(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "suppress_analysis_for_blocked": self.suppress_analysis_for_blocked,
            "auto_block_enabled": self.auto_block_enabled,
            "auto_block_min_severity": self.auto_block_min_severity,
            "auto_block_attack_only": self.auto_block_attack_only,
            "blocked": {
                ip: {"reason": e.reason, "added_at": e.added_at, "trigger": e.trigger}
                for ip, e in self.blocked.items()
            },
            "suppressed_packets_session": self.suppressed_packets_session,
        }

    @classmethod
    def from_json(cls, d: dict[str, Any]) -> PreventionState:
        raw_blocked = d.get("blocked") or {}
        blocked: dict[str, BlockEntry] = {}
        if isinstance(raw_blocked, dict):
            for ip, meta in raw_blocked.items():
                if not isinstance(meta, dict):
                    continue
                trig = meta.get("trigger") or "manual"
                if trig not in ("manual", "rule", "auto"):
                    trig = "manual"
                blocked[str(ip)] = BlockEntry(
                    reason=str(meta.get("reason") or ""),
                    added_at=str(meta.get("added_at") or _now_iso()),
                    trigger=trig,  # type: ignore[arg-type]
                )
        return cls(
            enabled=bool(d.get("enabled", False)),
            suppress_analysis_for_blocked=bool(d.get("suppress_analysis_for_blocked", True)),
            auto_block_enabled=bool(d.get("auto_block_enabled", False)),
            auto_block_min_severity=_normalize_severity(str(d.get("auto_block_min_severity", "high"))),
            auto_block_attack_only=bool(d.get("auto_block_attack_only", True)),
            blocked=blocked,
            suppressed_packets_session=int(d.get("suppressed_packets_session", 0) or 0),
        )


class PreventionService:
    def __init__(self) -> None:
        self._data_dir = Path(__file__).resolve().parents[3] / "data"
        self._path = self._data_dir / "prevention_store.json"
        self._lock = threading.Lock()
        self._state = PreventionState()
        self._load()

    def _load(self) -> None:
        try:
            if not self._path.exists():
                return
            payload = json.loads(self._path.read_text(encoding="utf-8"))
            if isinstance(payload, dict):
                self._state = PreventionState.from_json(payload)
                # Session counter is not restored across restarts
                self._state.suppressed_packets_session = 0
        except Exception as e:
            logger.warning("Could not load prevention store: %s", e)

    def _save(self) -> None:
        try:
            self._data_dir.mkdir(parents=True, exist_ok=True)
            self._path.write_text(
                json.dumps(self._state.to_json(), indent=2, sort_keys=True),
                encoding="utf-8",
            )
        except Exception as e:
            logger.warning("Could not persist prevention store: %s", e)

    @staticmethod
    def validate_ip(ip: str) -> str:
        ipaddress.ip_address(ip)
        return ip

    def should_suppress_source(self, ip: str) -> bool:
        with self._lock:
            if not self._state.enabled or not self._state.suppress_analysis_for_blocked:
                return False
            return ip in self._state.blocked

    def record_suppressed_packet(self) -> None:
        with self._lock:
            self._state.suppressed_packets_session += 1

    def reset_session_counters(self) -> None:
        with self._lock:
            self._state.suppressed_packets_session = 0
            self._save()

    def status(self) -> dict[str, Any]:
        with self._lock:
            st = self._state
            return {
                "enabled": st.enabled,
                "suppress_analysis_for_blocked": st.suppress_analysis_for_blocked,
                "auto_block_enabled": st.auto_block_enabled,
                "auto_block_min_severity": st.auto_block_min_severity,
                "auto_block_attack_only": st.auto_block_attack_only,
                "blocked_count": len(st.blocked),
                "blocked": {
                    ip: {"reason": e.reason, "added_at": e.added_at, "trigger": e.trigger}
                    for ip, e in sorted(st.blocked.items())
                },
                "suppressed_packets_session": st.suppressed_packets_session,
            }

    def configure(
        self,
        *,
        enabled: bool | None = None,
        suppress_analysis_for_blocked: bool | None = None,
        auto_block_enabled: bool | None = None,
        auto_block_min_severity: Severity | None = None,
        auto_block_attack_only: bool | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if enabled is not None:
                self._state.enabled = enabled
            if suppress_analysis_for_blocked is not None:
                self._state.suppress_analysis_for_blocked = suppress_analysis_for_blocked
            if auto_block_enabled is not None:
                self._state.auto_block_enabled = auto_block_enabled
            if auto_block_min_severity is not None:
                self._state.auto_block_min_severity = _normalize_severity(auto_block_min_severity)
            if auto_block_attack_only is not None:
                self._state.auto_block_attack_only = auto_block_attack_only
            self._save()
        return self.status()

    def block_ip(
        self,
        ip: str,
        *,
        reason: str,
        trigger: Literal["manual", "rule", "auto"],
    ) -> dict[str, Any]:
        ip = self.validate_ip(ip)
        with self._lock:
            self._state.blocked[ip] = BlockEntry(reason=reason, added_at=_now_iso(), trigger=trigger)
            self._save()
        return {"message": "blocked", "ip": ip}

    def unblock_ip(self, ip: str) -> dict[str, str]:
        with self._lock:
            if ip in self._state.blocked:
                del self._state.blocked[ip]
                self._save()
                return {"message": "unblocked", "ip": ip}
        return {"message": "not blocked", "ip": ip}

    def unblock_all(self) -> dict[str, int]:
        with self._lock:
            n = len(self._state.blocked)
            self._state.blocked.clear()
            self._save()
        return {"removed": n}

    def on_rule_prevent_action(self, source_ip: str, rule_name: str, action: str) -> None:
        act = (action or "").lower()
        if act not in ("drop", "reject"):
            return
        with self._lock:
            if not self._state.enabled:
                return
        try:
            ip = self.validate_ip(source_ip)
        except Exception:
            return
        reason = f"Signature rule action={act}: {rule_name}"
        self.block_ip(ip, reason=reason, trigger="rule")

    def on_alert_for_auto_block(
        self,
        *,
        source_ip: str,
        classification: str,
        severity: str,
    ) -> None:
        with self._lock:
            if not self._state.enabled or not self._state.auto_block_enabled:
                return
            if self._state.auto_block_attack_only and classification.lower() != _CLASSIFICATION_ATTACK:
                return
            min_rank = _SEVERITY_ORDER.get(self._state.auto_block_min_severity, 3)
            if _SEVERITY_ORDER.get(_normalize_severity(severity), 0) < min_rank:
                return
        try:
            ip = self.validate_ip(source_ip)
        except Exception:
            return
        if self.should_suppress_source(ip):
            return
        self.block_ip(
            ip,
            reason=f"Auto-block: {classification}/{severity}",
            trigger="auto",
        )


_prevention_instance: PreventionService | None = None


def get_prevention_service() -> PreventionService:
    global _prevention_instance
    if _prevention_instance is None:
        _prevention_instance = PreventionService()
    return _prevention_instance
