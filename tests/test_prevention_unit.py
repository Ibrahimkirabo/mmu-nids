"""Unit tests for intrusion prevention policy service."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_ROOT / "backend"))

from app.core import prevention_service as ps_mod
from app.core.prevention_service import PreventionService, PreventionState


@pytest.fixture()
def isolated_prevention(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> PreventionService:
    monkeypatch.setattr(ps_mod, "_prevention_instance", None)
    svc = PreventionService()
    svc._path = tmp_path / "prevention_store.json"
    svc._data_dir = tmp_path
    svc._state = PreventionState()
    return svc


def test_suppress_only_when_enabled_and_listed(isolated_prevention: PreventionService) -> None:
    svc = isolated_prevention
    assert not svc.should_suppress_source("192.0.2.1")
    svc.block_ip("192.0.2.10", reason="t", trigger="manual")
    assert not svc.should_suppress_source("192.0.2.10")
    svc.configure(enabled=True)
    assert svc.should_suppress_source("192.0.2.10")
    svc.configure(suppress_analysis_for_blocked=False)
    assert not svc.should_suppress_source("192.0.2.10")


def test_auto_block_respects_threshold(isolated_prevention: PreventionService) -> None:
    svc = isolated_prevention
    svc.configure(enabled=True, auto_block_enabled=True, auto_block_min_severity="high")
    svc.on_alert_for_auto_block(source_ip="192.0.2.20", classification="attack", severity="medium")
    assert "192.0.2.20" not in svc.status()["blocked"]
    svc.on_alert_for_auto_block(source_ip="192.0.2.20", classification="attack", severity="high")
    assert "192.0.2.20" in svc.status()["blocked"]


def test_rule_drop_blocked_only_when_enabled(isolated_prevention: PreventionService, tmp_path: Path) -> None:
    svc = isolated_prevention
    svc.on_rule_prevent_action("192.0.2.55", "R1", "drop")
    assert "192.0.2.55" not in svc._state.blocked
    svc.configure(enabled=True)
    svc.on_rule_prevent_action("192.0.2.56", "R2", "drop")
    assert "192.0.2.56" in svc._state.blocked


def test_persist_roundtrip(isolated_prevention: PreventionService) -> None:
    svc = isolated_prevention
    svc.block_ip("192.0.2.77", reason="persist", trigger="manual")
    svc.configure(enabled=True, auto_block_enabled=True)
    svc._save()
    raw = json.loads(svc._path.read_text(encoding="utf-8"))
    loaded = PreventionState.from_json(raw)
    assert "192.0.2.77" in loaded.blocked
    assert loaded.enabled is True
