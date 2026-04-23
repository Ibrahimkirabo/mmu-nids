from __future__ import annotations

from typing import Any, Literal, Optional
from datetime import datetime

from pydantic import BaseModel, Field


class TrafficSample(BaseModel):
    packet_size: int = Field(ge=40, le=65535)
    dst_port: int = Field(ge=1, le=65535)
    syn_flag: int = Field(ge=0, le=1)
    failed_logins: int = Field(ge=0, le=30)
    connection_rate: float = Field(ge=0, le=10000)


class Alert(BaseModel):
    id: int
    timestamp: str
    source_ip: str
    destination_ip: str
    classification: Literal["benign", "suspicious", "attack"]
    severity: Literal["low", "medium", "high", "critical"]
    confidence: float
    reason: str
    status: Literal["new", "investigating", "confirmed", "false_positive", "resolved"] = "new"
    feedback: Literal["unreviewed", "true_positive", "false_positive"] = "unreviewed"
    incident_id: Optional[str] = None
    composite_severity: Optional[float] = None


class Incident(BaseModel):
    id: str
    source_ip: str
    start_time: str
    last_update: str
    alert_count: int
    severity_score: float
    attack_types: list[str]
    target_ips: list[str]
    status: Literal["active", "resolved", "false_positive"] = "active"


class FeedbackRequest(BaseModel):
    alert_id: int
    label: Literal["true_positive", "false_positive"]


class SimulateRequest(BaseModel):
    count: int = Field(default=20, ge=1, le=200)
    mode: Literal["normal", "attack", "mixed"] = "mixed"


class AlertStatusUpdate(BaseModel):
    status: Literal["new", "investigating", "confirmed", "false_positive", "resolved"]


class SuricataIngestRequest(BaseModel):
    # Submit Suricata eve.json events (offline/off-lab). We keep this schema intentionally permissive
    # because eve.json event fields vary by Suricata version/rule.
    events: list[dict[str, Any]]
    default_packet_size: int = Field(default=120, ge=40, le=65535)
    default_failed_logins: int = Field(default=0, ge=0, le=30)
    default_connection_rate: float = Field(default=50, ge=0, le=10000)


class IncidentResolution(BaseModel):
    incident_id: str
    resolution: Literal["resolved", "false_positive"] = "resolved"

