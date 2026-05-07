from __future__ import annotations

import csv
import json
import ipaddress
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from typing import Literal

from ..core.memory_service import get_memory_service
from ..core.prevention_service import get_prevention_service
from ..core.schemas import Alert, AlertStatusUpdate, FeedbackRequest, SimulateRequest, SuricataIngestRequest, TrafficSample, Incident, IncidentResolution
from ..core.security import require_roles


router = APIRouter()

# Use a singleton in-memory service to share state across API modules.
service = get_memory_service()
REPORTS_DIR = Path(__file__).resolve().parents[3] / "data" / "reports"
EXPORTS_DIR = Path(__file__).resolve().parents[3] / "data" / "exports"
RULES_DIR = Path(__file__).resolve().parents[3] / "data" / "rules"
SIGNATURES_FILE = RULES_DIR / "signatures.json"


class SignatureRule(BaseModel):
    id: str
    name: str = Field(min_length=1)
    pattern: str = Field(min_length=1)
    severity: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    enabled: bool = True
    description: str | None = None
    protocol: str = Field(default="any", pattern="^(any|tcp|udp|icmp|ip)$")
    source_cidr: str | None = None
    destination_cidr: str | None = None
    source_port: str | None = None
    destination_port: str | None = None
    direction: str = Field(default="any", pattern="^(any|inbound|outbound|lateral)$")
    action: str = Field(default="alert", pattern="^(alert|drop|reject|log)$")
    updated_at: str | None = None


class SignatureUpdateRequest(BaseModel):
    id: str | None = None
    name: str = Field(min_length=1)
    pattern: str = Field(min_length=1)
    severity: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    enabled: bool = True
    description: str | None = None
    protocol: str = Field(default="any", pattern="^(any|tcp|udp|icmp|ip)$")
    source_cidr: str | None = None
    destination_cidr: str | None = None
    source_port: str | None = None
    destination_port: str | None = None
    direction: str = Field(default="any", pattern="^(any|inbound|outbound|lateral)$")
    action: str = Field(default="alert", pattern="^(alert|drop|reject|log)$")


class SignatureSimulationRequest(BaseModel):
    source_ip: str
    destination_ip: str
    source_port: int = Field(ge=0, le=65535)
    destination_port: int = Field(ge=0, le=65535)
    protocol: str = Field(default="tcp", pattern="^(tcp|udp|icmp|ip)$")
    monitor_ip: str | None = None


def _load_signatures() -> list[dict]:
    if not SIGNATURES_FILE.exists():
        return []
    try:
        payload = json.loads(SIGNATURES_FILE.read_text(encoding="utf-8"))
        if isinstance(payload, list):
            return [p for p in payload if isinstance(p, dict)]
        return []
    except Exception:
        return []


def _save_signatures(rows: list[dict]) -> None:
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    SIGNATURES_FILE.write_text(json.dumps(rows, indent=2), encoding="utf-8")


def _ip_match(ip: str, expr: str | None) -> bool:
    if not expr or expr in ("any", "*"):
        return True
    try:
        if "/" in expr:
            return ipaddress.ip_address(ip) in ipaddress.ip_network(expr, strict=False)
        return ip == expr
    except Exception:
        return False


def _port_match(port: int, expr: str | None) -> bool:
    if not expr or expr in ("any", "*"):
        return True
    txt = str(expr).strip().lower()
    if ":" in txt:
        try:
            a, b = txt.split(":", 1)
            return int(a) <= int(port) <= int(b)
        except Exception:
            return False
    try:
        return int(port) == int(txt)
    except Exception:
        return False


def _rule_matches_signature_flow(rule: dict, payload: SignatureSimulationRequest) -> bool:
    if not bool(rule.get("enabled", True)):
        return False
    proto = str(rule.get("protocol", "any")).lower()
    if proto not in ("any", "*") and proto != payload.protocol.lower():
        return False
    direction = str(rule.get("direction", "any")).lower()
    if direction == "inbound" and payload.monitor_ip and payload.destination_ip != payload.monitor_ip:
        return False
    if direction == "outbound" and payload.monitor_ip and payload.source_ip != payload.monitor_ip:
        return False
    if not _ip_match(payload.source_ip, rule.get("source_cidr") or rule.get("source_ip")):
        return False
    if not _ip_match(payload.destination_ip, rule.get("destination_cidr") or rule.get("destination_ip")):
        return False
    if not _port_match(payload.source_port, rule.get("source_port")):
        return False
    if not _port_match(payload.destination_port, rule.get("destination_port")):
        return False
    return True


def _model_rows(items: list[object]) -> list[dict]:
    rows: list[dict] = []
    for item in items:
        if hasattr(item, "model_dump"):
            rows.append(item.model_dump())  # type: ignore[union-attr]
        elif isinstance(item, dict):
            rows.append(item)
    return rows


def _write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    fieldnames = sorted({k for row in rows for k in row.keys()})
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "nids-backend"}


@router.post("/traffic/analyze")
def analyze(sample: TrafficSample, _: object = Depends(require_roles("admin"))) -> Alert | None:
    result = service.analyze(sample)
    return result


@router.get("/alerts")
def list_alerts(
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    classification: str | None = Query(default=None),
    source_ip: str | None = Query(default=None),
    destination_ip: str | None = Query(default=None),
    start_time: str | None = Query(default=None),
    end_time: str | None = Query(default=None),
    limit: int = Query(default=5000, ge=1, le=5000),
    offset: int = Query(default=0, ge=0),
    _: object = Depends(require_roles("viewer", "analyst", "admin")),
) -> list[Alert]:
    return service.query_alerts(
        status=status,
        severity=severity,
        classification=classification,
        source_ip=source_ip,
        destination_ip=destination_ip,
        start_time=start_time,
        end_time=end_time,
        limit=limit,
        offset=offset,
    )


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: int, _: object = Depends(require_roles("viewer", "analyst", "admin"))) -> Alert:
    alert = service.get_alert_by_id(alert_id)
    if alert is None:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="alert not found")
    return alert


@router.post("/alerts/feedback")
def feedback(payload: FeedbackRequest, _: object = Depends(require_roles("analyst", "admin"))) -> dict[str, str]:
    return service.apply_feedback(payload)


@router.patch("/alerts/{alert_id}/status")
def patch_alert_status(
    alert_id: int,
    payload: AlertStatusUpdate,
    _: object = Depends(require_roles("analyst", "admin")),
) -> dict[str, str]:
    return service.update_alert_status(alert_id, payload)


@router.get("/metrics")
def get_metrics(_: object = Depends(require_roles("viewer", "analyst", "admin"))) -> dict[str, float | int]:
    return service.metrics()


class PreventionConfigBody(BaseModel):
    enabled: bool | None = None
    suppress_analysis_for_blocked: bool | None = None
    auto_block_enabled: bool | None = None
    auto_block_min_severity: Literal["low", "medium", "high", "critical"] | None = None
    auto_block_attack_only: bool | None = None


class PreventionManualBlockBody(BaseModel):
    ip: str
    reason: str = "Manual block from console"


@router.get("/prevention/status")
def prevention_status(_: object = Depends(require_roles("viewer", "analyst", "admin"))) -> dict[str, object]:
    return get_prevention_service().status()


@router.patch("/prevention/config")
def prevention_config(
    body: PreventionConfigBody,
    _: object = Depends(require_roles("admin")),
) -> dict[str, object]:
    return get_prevention_service().configure(
        enabled=body.enabled,
        suppress_analysis_for_blocked=body.suppress_analysis_for_blocked,
        auto_block_enabled=body.auto_block_enabled,
        auto_block_min_severity=body.auto_block_min_severity,
        auto_block_attack_only=body.auto_block_attack_only,
    )


@router.post("/prevention/block")
def prevention_block_manual(
    body: PreventionManualBlockBody,
    _: object = Depends(require_roles("analyst", "admin")),
) -> dict[str, str]:
    try:
        return get_prevention_service().block_ip(body.ip, reason=body.reason, trigger="manual")
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@router.delete("/prevention/block/{ip}")
def prevention_unblock(
    ip: str,
    _: object = Depends(require_roles("analyst", "admin")),
) -> dict[str, str]:
    return get_prevention_service().unblock_ip(ip)


@router.post("/prevention/block/clear")
def prevention_clear_blocks(_: object = Depends(require_roles("admin"))) -> dict[str, int]:
    return get_prevention_service().unblock_all()


@router.post("/prevention/counters/reset")
def prevention_reset_session_counters(_: object = Depends(require_roles("admin"))) -> dict[str, str]:
    get_prevention_service().reset_session_counters()
    return {"message": "session suppression counter reset"}


@router.post("/simulate")
def simulate(payload: SimulateRequest, _: object = Depends(require_roles("admin"))) -> dict[str, int]:
    return service.simulate(payload)


@router.post("/records/reset")
def reset_records(_: object = Depends(require_roles("admin"))) -> dict[str, int | str]:
    before = service.reset_records()
    return {
        "message": "records reset",
        "alerts_cleared": before["alerts"],
        "incidents_cleared": before["incidents"],
        "samples_cleared": before["samples"],
    }


@router.post("/suricata/eve/ingest")
def ingest_suricata(payload: SuricataIngestRequest, _: object = Depends(require_roles("admin"))) -> dict[str, int]:
    return service.ingest_suricata_events(payload)


@router.get("/incidents")
def list_incidents(
    status: str | None = Query(default=None),
    source_ip: str | None = Query(default=None),
    limit: int = Query(default=5000, ge=1, le=5000),
    offset: int = Query(default=0, ge=0),
    _: object = Depends(require_roles("viewer", "analyst", "admin")),
) -> list[Incident]:
    return service.query_incidents(
        status=status,
        source_ip=source_ip,
        limit=limit,
        offset=offset,
    )


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: str, _: object = Depends(require_roles("viewer", "analyst", "admin"))) -> Incident:
    incident = service.get_incident(incident_id)
    if incident is None:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="incident not found")
    return incident


@router.post("/incidents/resolve")
def resolve_incident(payload: IncidentResolution, _: object = Depends(require_roles("analyst", "admin"))) -> dict[str, str]:
    return service.resolve_incident(payload)


@router.post("/pcap/upload")
async def ingest_pcap(
    file: UploadFile = File(...),
    max_flows: int = 2000,
    packet_limit: int = 0,
    _: object = Depends(require_roles("admin")),
) -> dict[str, int | float]:
    pcap_bytes = await file.read()
    return service.ingest_pcap_bytes(
        pcap_bytes,
        max_flows=max_flows,
        packet_limit=packet_limit,
    )


@router.get("/records/export")
def export_records(
    kind: str = Query(pattern="^(alerts|incidents)$"),
    format: str = Query(default="csv", pattern="^(csv|json)$"),
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    classification: str | None = Query(default=None),
    source_ip: str | None = Query(default=None),
    destination_ip: str | None = Query(default=None),
    start_time: str | None = Query(default=None),
    end_time: str | None = Query(default=None),
    limit: int = Query(default=5000, ge=1, le=20000),
    offset: int = Query(default=0, ge=0),
    _: object = Depends(require_roles("analyst", "admin")),
) -> dict[str, str | int]:
    if kind == "alerts":
        rows = _model_rows(
            service.query_alerts(
                status=status,
                severity=severity,
                classification=classification,
                source_ip=source_ip,
                destination_ip=destination_ip,
                start_time=start_time,
                end_time=end_time,
                limit=limit,
                offset=offset,
            )
        )
    else:
        rows = _model_rows(
            service.query_incidents(
                status=status,
                source_ip=source_ip,
                limit=limit,
                offset=offset,
            )
        )

    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    ext = "json" if format == "json" else "csv"
    filename = f"{kind}_{stamp}_{uuid4().hex[:8]}.{ext}"
    out_path = EXPORTS_DIR / filename

    if format == "json":
        out_path.write_text(
            json.dumps({"kind": kind, "count": len(rows), "rows": rows}, indent=2),
            encoding="utf-8",
        )
    else:
        _write_csv(out_path, rows)

    return {
        "message": "export generated",
        "kind": kind,
        "format": format,
        "count": len(rows),
        "filename": filename,
        "download_url": f"/api/v1/records/download/{filename}",
    }


@router.get("/records/download/{filename}")
def download_record_file(
    filename: str,
    _: object = Depends(require_roles("analyst", "admin")),
) -> FileResponse:
    path = EXPORTS_DIR / filename
    if not path.exists() or not path.is_file():
        raise HTTPException(status_code=404, detail="file not found")
    media = "application/json" if path.suffix.lower() == ".json" else "text/csv"
    return FileResponse(path=path, filename=filename, media_type=media)


@router.post("/reports/generate")
def generate_report(
    report_type: str = Query(default="summary", pattern="^(summary|alerts|incidents)$"),
    start_time: str | None = Query(default=None),
    end_time: str | None = Query(default=None),
    _: object = Depends(require_roles("analyst", "admin")),
) -> dict[str, str | int]:
    report_id = f"report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:6]}"
    alerts = _model_rows(
        service.query_alerts(
            start_time=start_time,
            end_time=end_time,
            limit=10000,
            offset=0,
        )
    )
    incidents = _model_rows(service.query_incidents(limit=10000, offset=0))
    metrics = service.metrics()

    payload = {
        "report_id": report_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "report_type": report_type,
        "filters": {"start_time": start_time, "end_time": end_time},
        "metrics": metrics,
        "totals": {"alerts": len(alerts), "incidents": len(incidents)},
    }
    if report_type in ("summary", "alerts"):
        payload["alerts"] = alerts
    if report_type in ("summary", "incidents"):
        payload["incidents"] = incidents

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    filename = f"{report_id}.json"
    out_path = REPORTS_DIR / filename
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    return {
        "message": "report generated",
        "report_id": report_id,
        "filename": filename,
        "download_url": f"/api/v1/reports/download/{filename}",
    }


@router.get("/reports/download/{filename}")
def download_report(
    filename: str,
    _: object = Depends(require_roles("analyst", "admin")),
) -> FileResponse:
    path = REPORTS_DIR / filename
    if not path.exists() or not path.is_file():
        raise HTTPException(status_code=404, detail="report not found")
    return FileResponse(path=path, filename=filename, media_type="application/json")


@router.get("/rules/signatures")
def list_signature_rules(_: object = Depends(require_roles("viewer", "analyst", "admin"))) -> list[SignatureRule]:
    rows = _load_signatures()
    return [SignatureRule(**r) for r in rows]


@router.post("/rules/signatures")
def upsert_signature_rule(
    payload: SignatureUpdateRequest,
    _: object = Depends(require_roles("analyst", "admin")),
) -> SignatureRule:
    rows = _load_signatures()
    now = datetime.now(timezone.utc).isoformat()
    target_id = payload.id or f"sig_{uuid4().hex[:10]}"
    updated = None
    for idx, row in enumerate(rows):
        if row.get("id") == target_id:
            row.update(
                {
                    "id": target_id,
                    "name": payload.name,
                    "pattern": payload.pattern,
                    "severity": payload.severity,
                    "enabled": payload.enabled,
                    "description": payload.description,
                    "protocol": payload.protocol,
                    "source_cidr": payload.source_cidr,
                    "destination_cidr": payload.destination_cidr,
                    "source_port": payload.source_port,
                    "destination_port": payload.destination_port,
                    "direction": payload.direction,
                    "action": payload.action,
                    "updated_at": now,
                }
            )
            rows[idx] = row
            updated = row
            break
    if updated is None:
        updated = {
            "id": target_id,
            "name": payload.name,
            "pattern": payload.pattern,
            "severity": payload.severity,
            "enabled": payload.enabled,
            "description": payload.description,
            "protocol": payload.protocol,
            "source_cidr": payload.source_cidr,
            "destination_cidr": payload.destination_cidr,
            "source_port": payload.source_port,
            "destination_port": payload.destination_port,
            "direction": payload.direction,
            "action": payload.action,
            "updated_at": now,
        }
        rows.append(updated)
    _save_signatures(rows)
    return SignatureRule(**updated)


@router.delete("/rules/signatures/{rule_id}")
def delete_signature_rule(
    rule_id: str,
    _: object = Depends(require_roles("analyst", "admin")),
) -> dict[str, str]:
    rows = _load_signatures()
    filtered = [r for r in rows if r.get("id") != rule_id]
    if len(filtered) == len(rows):
        raise HTTPException(status_code=404, detail="rule not found")
    _save_signatures(filtered)
    return {"message": "rule deleted", "id": rule_id}


@router.post("/rules/signatures/update")
def update_signature_feed(_: object = Depends(require_roles("analyst", "admin"))) -> dict[str, int | str]:
    """
    Signature update manager hook.
    Current implementation refreshes timestamps and seeds baseline rules if empty.
    """
    rows = _load_signatures()
    now = datetime.now(timezone.utc).isoformat()
    if not rows:
        rows = [
            {
                "id": "sig_dns_tunnel",
                "name": "DNS Tunneling Heuristic",
                "pattern": "dns_query_length > 120 OR high_entropy_subdomain",
                "severity": "high",
                "enabled": True,
                "description": "Flags probable DNS tunneling behavior.",
                "updated_at": now,
            },
            {
                "id": "sig_port_scan",
                "name": "Horizontal Port Scan",
                "pattern": "syn_to_many_ports_within_10s",
                "severity": "medium",
                "enabled": True,
                "description": "Detects rapid SYN probes to many destination ports.",
                "updated_at": now,
            },
        ]
    else:
        for row in rows:
            row["updated_at"] = now
    _save_signatures(rows)
    return {"message": "signature feed updated", "count": len(rows)}


@router.get("/rules/signatures/export")
def export_signature_rules(
    format: str = Query(default="json", pattern="^(json|suricata)$"),
    _: object = Depends(require_roles("analyst", "admin")),
) -> FileResponse:
    rows = _load_signatures()
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    if format == "json":
        out_path = RULES_DIR / f"signatures_{stamp}.json"
        out_path.write_text(json.dumps(rows, indent=2), encoding="utf-8")
        return FileResponse(path=out_path, filename=out_path.name, media_type="application/json")

    # Suricata-like textual rules export (lightweight mapping from custom rule fields).
    lines: list[str] = []
    sid = 1000000
    sev_map = {"low": 4, "medium": 3, "high": 2, "critical": 1}
    for r in rows:
        if not r.get("enabled", True):
            continue
        msg = str(r.get("name", "NIDS Rule")).replace('"', "'")
        pattern = str(r.get("pattern", "content:unknown")).replace('"', "'")
        proto = str(r.get("protocol", "ip"))
        src = str(r.get("source_cidr", "any"))
        dst = str(r.get("destination_cidr", "any"))
        sport = str(r.get("source_port", "any"))
        dport = str(r.get("destination_port", "any"))
        priority = sev_map.get(str(r.get("severity", "medium")).lower(), 3)
        lines.append(
            f'alert {proto} {src} {sport} -> {dst} {dport} (msg:"{msg}"; content:"{pattern}"; sid:{sid}; rev:1; priority:{priority};)'
        )
        sid += 1
    out_path = RULES_DIR / f"signatures_{stamp}.rules"
    out_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return FileResponse(path=out_path, filename=out_path.name, media_type="text/plain")


@router.post("/rules/signatures/import")
async def import_signature_rules(
    file: UploadFile = File(...),
    mode: str = Query(default="merge", pattern="^(merge|replace)$"),
    _: object = Depends(require_roles("analyst", "admin")),
) -> dict[str, int | str]:
    content = (await file.read()).decode("utf-8", errors="ignore")
    imported: list[dict] = []
    now = datetime.now(timezone.utc).isoformat()

    if file.filename and file.filename.lower().endswith(".json"):
        payload = json.loads(content or "[]")
        if not isinstance(payload, list):
            raise HTTPException(status_code=400, detail="JSON import payload must be an array")
        for row in payload:
            if not isinstance(row, dict):
                continue
            if not row.get("name") or not row.get("pattern"):
                continue
            imported.append(
                {
                    "id": str(row.get("id") or f"sig_{uuid4().hex[:10]}"),
                    "name": str(row.get("name")).strip(),
                    "pattern": str(row.get("pattern")).strip(),
                    "severity": str(row.get("severity") or "medium"),
                    "enabled": bool(row.get("enabled", True)),
                    "description": row.get("description"),
                    "updated_at": now,
                }
            )
    else:
        # Parse simple Suricata-like lines; extract msg and content when present.
        for line in content.splitlines():
            txt = line.strip()
            if not txt or txt.startswith("#"):
                continue
            msg = "Imported Suricata rule"
            patt = txt
            if 'msg:"' in txt:
                try:
                    msg = txt.split('msg:"', 1)[1].split('"', 1)[0]
                except Exception:
                    pass
            if 'content:"' in txt:
                try:
                    patt = txt.split('content:"', 1)[1].split('"', 1)[0]
                except Exception:
                    patt = txt
            imported.append(
                {
                    "id": f"sig_{uuid4().hex[:10]}",
                    "name": msg,
                    "pattern": patt,
                    "severity": "medium",
                    "enabled": True,
                    "description": "Imported from Suricata-like rules file",
                    "updated_at": now,
                }
            )

    existing = _load_signatures()
    if mode == "replace":
        final_rows = imported
    else:
        by_id = {str(r.get("id")): r for r in existing}
        for row in imported:
            by_id[str(row["id"])] = row
        final_rows = list(by_id.values())
    _save_signatures(final_rows)
    return {"message": "signatures imported", "imported": len(imported), "total": len(final_rows)}


@router.post("/rules/signatures/simulate")
def simulate_signature_match(
    payload: SignatureSimulationRequest,
    _: object = Depends(require_roles("analyst", "admin")),
) -> dict:
    rules = _load_signatures()
    matches = [r for r in rules if _rule_matches_signature_flow(r, payload)]
    sev_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    highest = "low"
    for r in matches:
        s = str(r.get("severity", "low")).lower()
        if sev_rank.get(s, 1) > sev_rank.get(highest, 1):
            highest = s
    classification = "benign"
    if highest in ("high", "critical"):
        classification = "attack"
    elif matches:
        classification = "suspicious"

    return {
        "input": payload.model_dump(),
        "matches": [
            {
                "id": r.get("id"),
                "name": r.get("name"),
                "severity": r.get("severity"),
                "action": r.get("action"),
                "pattern": r.get("pattern"),
                "protocol": r.get("protocol"),
                "source_cidr": r.get("source_cidr"),
                "destination_cidr": r.get("destination_cidr"),
                "source_port": r.get("source_port"),
                "destination_port": r.get("destination_port"),
                "direction": r.get("direction"),
            }
            for r in matches
        ],
        "match_count": len(matches),
        "predicted_severity": highest if matches else "low",
        "predicted_classification": classification,
    }

