#!/usr/bin/env python3
"""
Simplified NIDS service using in-memory storage for immediate functionality.
This bypasses PostgreSQL issues while maintaining all core features.
"""

from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional
import json
import logging

from .schemas import Alert, AlertStatusUpdate, FeedbackRequest, SimulateRequest, SuricataIngestRequest, TrafficSample, Incident, IncidentResolution
from .alert_lifecycle import AlertLifecycleManager
from .prevention_service import get_prevention_service
from . import detection_policy

logger = logging.getLogger(__name__)

class InMemoryNIDSService:
    """
    In-memory NIDS service that maintains all functionality without database dependency.
    Provides immediate working system while database issues are resolved.
    """
    
    def __init__(self):
        self._data_dir = Path(__file__).resolve().parents[3] / "data"
        self._state_path = self._data_dir / "records_store.json"

        # Core storage
        self.alerts: List[Alert] = []
        self.samples: Dict[int, TrafficSample] = {}
        self.incidents: Dict[str, Incident] = {}
        self.next_id = 1
        
        # Lifecycle management
        self.lifecycle_manager = AlertLifecycleManager()
        
        # Feature engineering (keep existing)
        from .feature_engineering import NSLKDDFeatureEngineer
        from .nids_service import NIDSService
        
        temp_service = NIDSService()
        self.feature_engineer = temp_service.feature_engineer
        self.use_nsl_kdd_model = temp_service.use_nsl_kdd_model
        
        if self.use_nsl_kdd_model:
            self.model = temp_service.model
            self._predict_with_model = temp_service._predict_with_model
            self._vectorize = temp_service._vectorize
            self._signature_score = temp_service._signature_score
            self._human_reason = temp_service._human_reason
            self._severity = temp_service._severity

        self._load_state()

    @staticmethod
    def _parse_iso_dt(value: str) -> Optional[datetime]:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except Exception:
            return None

    def _load_state(self) -> None:
        """Load persisted alerts/incidents from disk if present."""
        try:
            if not self._state_path.exists():
                return
            payload = json.loads(self._state_path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                return

            raw_alerts = payload.get("alerts", [])
            raw_samples = payload.get("samples", {})
            raw_incidents = payload.get("incidents", {})

            self.alerts = []
            for item in raw_alerts:
                if isinstance(item, dict):
                    self.alerts.append(Alert(**item))

            self.samples = {}
            if isinstance(raw_samples, dict):
                for k, v in raw_samples.items():
                    if not isinstance(v, dict):
                        continue
                    try:
                        self.samples[int(k)] = TrafficSample(**v)
                    except Exception:
                        continue

            self.incidents = {}
            if isinstance(raw_incidents, dict):
                for k, v in raw_incidents.items():
                    if not isinstance(v, dict):
                        continue
                    try:
                        self.incidents[k] = Incident(**v)
                    except Exception:
                        continue

            max_alert_id = max((a.id for a in self.alerts), default=0)
            self.next_id = max_alert_id + 1
            logger.info(
                "Loaded persisted records: %s alerts, %s incidents",
                len(self.alerts),
                len(self.incidents),
            )
        except Exception as e:
            logger.warning("Could not load persisted records: %s", e)

    def _save_state(self) -> None:
        """Persist alerts/incidents/samples to disk."""
        try:
            self._data_dir.mkdir(parents=True, exist_ok=True)
            payload = {
                "alerts": [a.model_dump() for a in self.alerts],
                "samples": {str(k): v.model_dump() for k, v in self.samples.items()},
                "incidents": {k: v.model_dump() for k, v in self.incidents.items()},
                "next_id": self.next_id,
                "saved_at": datetime.now(timezone.utc).isoformat(),
            }
            self._state_path.write_text(
                json.dumps(payload, indent=2, sort_keys=True),
                encoding="utf-8",
            )
        except Exception as e:
            logger.warning("Could not persist records: %s", e)
    
    def analyze(self, sample, *, source_ip_override: str = None, destination_ip_override: str = None) -> Optional[Alert]:
        """Analyze traffic sample with lifecycle management."""
        # Use existing analysis logic
        if not isinstance(sample, TrafficSample):
            sample = TrafficSample(**sample)
        
        vector = self._vectorize(sample)
        ml_score = self._predict_with_model(vector)
        sig_score, sig_reason = self._signature_score(sample)
        label, hybrid_score = detection_policy.classify_traffic(ml_score, sig_score, sig_reason)

        # Do not persist or surface benign traffic on busy mirror links
        if label == "benign":
            return None

        # Create alert
        alert = Alert(
            id=self.next_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            source_ip=source_ip_override or "10.10.0.10",
            destination_ip=destination_ip_override or f"10.10.1.{(sample.dst_port % 200) + 1}",
            classification=label,
            severity=detection_policy.severity_from_score(hybrid_score, label),
            confidence=round(hybrid_score, 3),
            reason=self._human_reason(sample, sig_reason, ml_score, self.use_nsl_kdd_model)
        )
        
        # Process through lifecycle management
        processed_alert, incident = self.lifecycle_manager.process_alert(alert)
        
        if processed_alert is None:
            # Alert was deduplicated
            return None
        
        # Add incident ID if correlated
        if incident:
            processed_alert.incident_id = incident.id
            # Store incident
            self.incidents[incident.id] = Incident(
                id=incident.id,
                source_ip=incident.source_ip,
                start_time=incident.start_time.isoformat(),
                last_update=incident.last_update.isoformat(),
                alert_count=incident.alert_count,
                severity_score=incident.severity_score,
                attack_types=list(incident.attack_types),
                target_ips=list(incident.target_ips),
                status=incident.status
            )
        
        # Store alert and sample
        self.alerts.insert(0, processed_alert)
        self.samples[processed_alert.id] = sample
        self.next_id += 1

        get_prevention_service().on_alert_for_auto_block(
            source_ip=processed_alert.source_ip,
            classification=str(processed_alert.classification),
            severity=str(processed_alert.severity),
        )
        
        self._save_state()
        
        return processed_alert
    
    def get_alerts(self, limit: int = 5000, status: Optional[str] = None) -> List[Alert]:
        """Get alerts with optional filtering."""
        if status:
            filtered = [a for a in self.alerts if a.status == status]
            return filtered[:limit]
        return self.alerts[:limit]
    
    def get_alert_by_id(self, alert_id: int) -> Optional[Alert]:
        """Get specific alert by ID."""
        for alert in self.alerts:
            if alert.id == alert_id:
                return alert
        return None
    
    def update_alert_status(self, alert_id: int, payload) -> Dict[str, str]:
        """Update alert status."""
        for alert in self.alerts:
            if alert.id == alert_id:
                alert.status = payload.status
                self._save_state()
                return {"message": "status updated"}
        return {"message": "alert not found"}
    
    def apply_feedback(self, payload) -> Dict[str, str]:
        """Apply feedback to alert."""
        for alert in self.alerts:
            if alert.id == payload.alert_id:
                alert.feedback = payload.label
                if payload.label == "true_positive":
                    alert.status = "confirmed"
                else:
                    alert.status = "false_positive"
                self._save_state()
                return {"message": "feedback applied"}
        return {"message": "alert not found"}
    
    def get_incidents(self) -> List[Incident]:
        """Get all incidents."""
        return list(self.incidents.values())
    
    def get_incident(self, incident_id: str) -> Optional[Incident]:
        """Get specific incident by ID."""
        return self.incidents.get(incident_id)
    
    def resolve_incident(self, payload: IncidentResolution) -> Dict[str, str]:
        """Resolve incident."""
        success = self.lifecycle_manager.resolve_incident(payload.incident_id, payload.resolution)
        if success and payload.incident_id in self.incidents:
            self.incidents[payload.incident_id].status = payload.resolution
            self._save_state()
            return {"message": f"incident {payload.incident_id} resolved"}
        return {"message": "incident not found"}
    
    def metrics(self) -> Dict[str, int | float]:
        """Get system metrics."""
        total = len(self.alerts)
        attacks = len([a for a in self.alerts if a.classification == "attack"])
        suspicious = len([a for a in self.alerts if a.classification == "suspicious"])
        false_pos = len([a for a in self.alerts if a.feedback == "false_positive"])
        true_pos = len([a for a in self.alerts if a.feedback == "true_positive"])
        precision_proxy = round(true_pos / (true_pos + false_pos), 3) if (true_pos + false_pos) else 0.0

        # Get lifecycle statistics
        lifecycle_stats = self.lifecycle_manager.get_alert_statistics()
        incident_summary = self.lifecycle_manager.get_incident_summary()

        prev = get_prevention_service().status()
        return {
            "total_alerts": total,
            "attack_alerts": attacks,
            "suspicious_alerts": suspicious,
            "false_positive_feedback": false_pos,
            "precision_proxy": precision_proxy,
            "unique_patterns": lifecycle_stats["unique_patterns"],
            "dedup_cache_size": lifecycle_stats["dedup_cache_size"],
            "total_incidents": incident_summary["total_incidents"],
            "active_incidents": incident_summary["active_incidents"],
            "resolved_incidents": incident_summary["resolved_incidents"],
            "prevention_enabled": 1 if prev["enabled"] else 0,
            "prevention_blocked_ips": prev["blocked_count"],
            "prevention_suppressed_packets_session": prev["suppressed_packets_session"],
        }

    def ingest_external_alert(
        self,
        *,
        source_ip: str,
        destination_ip: str,
        classification: str,
        severity: str,
        confidence: float,
        reason: str,
        status: str = "new",
        dedup_policy: str = "flood",
    ) -> Optional[Alert]:
        """Ingest externally detected alerts (e.g. realtime analyzer heuristics) into the main feed."""
        alert = Alert(
            id=self.next_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            source_ip=source_ip or "0.0.0.0",
            destination_ip=destination_ip or "0.0.0.0",
            classification=classification,
            severity=severity,
            confidence=round(max(0.0, min(confidence, 1.0)), 3),
            reason=reason,
            status=status,
        )
        processed_alert, incident = self.lifecycle_manager.process_alert(
            alert, dedup_policy=dedup_policy
        )
        if processed_alert is None:
            return None

        if incident:
            processed_alert.incident_id = incident.id
            self.incidents[incident.id] = Incident(
                id=incident.id,
                source_ip=incident.source_ip,
                start_time=incident.start_time.isoformat(),
                last_update=incident.last_update.isoformat(),
                alert_count=incident.alert_count,
                severity_score=incident.severity_score,
                attack_types=list(incident.attack_types),
                target_ips=list(incident.target_ips),
                status=incident.status,
            )

        self.alerts.insert(0, processed_alert)
        self.next_id += 1
        get_prevention_service().on_alert_for_auto_block(
            source_ip=processed_alert.source_ip,
            classification=str(processed_alert.classification),
            severity=str(processed_alert.severity),
        )
        self._save_state()
        return processed_alert

    def reset_records(self) -> Dict[str, int]:
        """Hard reset persisted and in-memory alerting records for a clean capture session."""
        before = {
            "alerts": len(self.alerts),
            "incidents": len(self.incidents),
            "samples": len(self.samples),
        }
        self.alerts = []
        self.samples = {}
        self.incidents = {}
        self.next_id = 1
        # Reset lifecycle caches/incidents to avoid stale dedup/correlation effects.
        self.lifecycle_manager = AlertLifecycleManager()
        self._save_state()
        return before
    
    def ingest_suricata_events(self, payload) -> Dict[str, int]:
        """Ingest Suricata events."""
        generated = 0
        
        # Handle both dict and object payload
        events = payload.get("events", []) if isinstance(payload, dict) else getattr(payload, "events", [])
        
        for event in events:
            if not isinstance(event, dict):
                continue
            
            # Extract basic event data
            src_ip = event.get("src_ip")
            dest_ip = event.get("dest_ip")
            dest_port = self._extract_port(event)
            
            if not all([src_ip, dest_ip, dest_port]):
                continue
            
            # Create traffic sample
            sample = TrafficSample(
                packet_size=payload.default_packet_size,
                dst_port=dest_port,
                syn_flag=self._extract_syn_flag(event),
                failed_logins=payload.default_failed_logins,
                connection_rate=payload.default_connection_rate,
            )
            
            # Analyze
            alert = self.analyze(sample, source_ip_override=src_ip, destination_ip_override=dest_ip)
            if alert:
                generated += 1
        
        return {"events_seen": len(payload.events), "alerts_generated": generated}

    def query_alerts(
        self,
        *,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        classification: Optional[str] = None,
        source_ip: Optional[str] = None,
        destination_ip: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        limit: int = 5000,
        offset: int = 0,
    ) -> List[Alert]:
        """Query alerts with filter/pagination for API reporting and downloads."""
        filtered = list(self.alerts)

        if status:
            filtered = [a for a in filtered if a.status == status]
        if severity:
            filtered = [a for a in filtered if a.severity == severity]
        if classification:
            filtered = [a for a in filtered if a.classification == classification]
        if source_ip:
            filtered = [a for a in filtered if a.source_ip == source_ip]
        if destination_ip:
            filtered = [a for a in filtered if a.destination_ip == destination_ip]

        start_dt = self._parse_iso_dt(start_time) if start_time else None
        end_dt = self._parse_iso_dt(end_time) if end_time else None
        if start_dt or end_dt:
            tmp: List[Alert] = []
            for a in filtered:
                ts = self._parse_iso_dt(a.timestamp)
                if ts is None:
                    continue
                if start_dt and ts < start_dt:
                    continue
                if end_dt and ts > end_dt:
                    continue
                tmp.append(a)
            filtered = tmp

        return filtered[offset : offset + max(1, limit)]

    def query_incidents(
        self,
        *,
        status: Optional[str] = None,
        source_ip: Optional[str] = None,
        limit: int = 200,
        offset: int = 0,
    ) -> List[Incident]:
        incidents = list(self.incidents.values())
        incidents.sort(key=lambda i: i.last_update, reverse=True)
        if status:
            incidents = [i for i in incidents if i.status == status]
        if source_ip:
            incidents = [i for i in incidents if i.source_ip == source_ip]
        return incidents[offset : offset + max(1, limit)]
    
    def simulate(self, payload) -> Dict[str, int]:
        """Simulate traffic.

        Each iteration varies source/destination slightly so lifecycle dedup does not
        suppress an entire batch (same pattern within 60s would only keep 1 alert).
        """
        import random

        generated = 0

        for i in range(payload.count):
            # Vary endpoints so dedup window does not collapse the whole run into one alert
            src_octet = 10 + (i % 200)
            dst_octet = 20 + ((i * 3) % 180)
            src_ip = f"10.10.{src_octet}.{dst_octet}"
            dst_ip = f"10.20.{dst_octet % 200}.{src_octet % 200}"

            if payload.mode == "normal":
                sample = TrafficSample(
                    packet_size=120,
                    dst_port=80,
                    syn_flag=0,
                    failed_logins=0,
                    connection_rate=25,
                )
            elif payload.mode == "attack":
                sample = TrafficSample(
                    packet_size=random.randint(60, 140),
                    dst_port=random.choice([22, 23, 445, 3389]),
                    syn_flag=1,
                    failed_logins=random.randint(3, 12),
                    connection_rate=random.randint(150, 900),
                )
            else:  # mixed
                sample = TrafficSample(
                    packet_size=random.randint(40, 1500),
                    dst_port=random.choice([22, 80, 443, 3389]),
                    syn_flag=random.choice([0, 1]),
                    failed_logins=random.randint(0, 10),
                    connection_rate=random.randint(10, 500),
                )

            alert = self.analyze(sample, source_ip_override=src_ip, destination_ip_override=dst_ip)
            if alert:
                generated += 1

        return {"generated": generated}
    
    def _extract_port(self, event: Dict) -> Optional[int]:
        """Extract destination port from event."""
        for key in ["dest_port", "dst_port"]:
            if key in event:
                try:
                    return int(event[key])
                except (ValueError, TypeError):
                    continue
        return None
    
    def _extract_syn_flag(self, event: Dict) -> int:
        """Extract SYN flag from event."""
        tcp = event.get("tcp", {})
        if isinstance(tcp, dict):
            flags = tcp.get("flags", {})
            if isinstance(flags, dict):
                syn = flags.get("SYN") or flags.get("syn") or flags.get("Syn") or flags.get("S")
                return 1 if syn else 0
        return 0


_memory_service_instance: InMemoryNIDSService | None = None


def get_memory_service() -> InMemoryNIDSService:
    """Return a process-wide singleton in-memory service instance."""
    global _memory_service_instance
    if _memory_service_instance is None:
        _memory_service_instance = InMemoryNIDSService()
    return _memory_service_instance
