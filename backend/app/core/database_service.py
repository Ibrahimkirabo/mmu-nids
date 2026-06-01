"""
Database service integration for NIDS.
Replaces in-memory storage with PostgreSQL persistence.
"""

from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
import logging

from .database import db_manager, alert_repo, incident_repo, Alert, Incident
from .schemas import Alert as AlertSchema, Incident as IncidentSchema, IncidentResolution
from .alert_lifecycle import AlertLifecycleManager

logger = logging.getLogger(__name__)

class DatabaseNIDSService:
    """
    Database-backed NIDS service that replaces in-memory storage.
    Integrates with existing alert lifecycle management.
    """
    
    def __init__(self):
        # Initialize database if not already done
        if db_manager.engine is None:
            db_manager.initialize()
        
        # Keep lifecycle manager for deduplication and correlation
        self.lifecycle_manager = AlertLifecycleManager()
        
        # Import feature engineering (keep existing functionality)
        from .feature_engineering import NSLKDDFeatureEngineer
        from .nids_service import NIDSService
        
        # Use a temporary service to access feature engineering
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
    
    def analyze(self, sample, *, source_ip_override: str = None, destination_ip_override: str = None) -> Optional[AlertSchema]:
        """
        Analyze traffic sample and store alert in database.
        Returns None if alert was deduplicated.
        """
        # Use existing analysis logic
        from .schemas import TrafficSample
        
        if not isinstance(sample, TrafficSample):
            sample = TrafficSample(**sample)
        
        from . import detection_policy

        vector = self._vectorize(sample)
        ml_score = self._predict_with_model(vector)
        sig_score, sig_reason = self._signature_score(sample)
        label, hybrid_score = detection_policy.classify_traffic(ml_score, sig_score, sig_reason)

        if label == "benign":
            return None

        # Create alert object
        alert_data = {
            "source_ip": source_ip_override or "10.10.0.10",
            "dest_ip": destination_ip_override or f"10.10.1.{(sample.dst_port % 200) + 1}",
            "source_port": sample.dst_port,
            "dest_port": sample.dst_port,
            "protocol": "TCP",  # Simplified
            "detection_type": "hybrid",
            "alert_name": f"{label.upper()}_{sample.dst_port}",
            "classification": label,
            "severity": self._map_severity_to_score(detection_policy.severity_from_score(hybrid_score, label)),
            "ml_confidence": float(round(hybrid_score, 3)),
            "ml_prediction": "true_positive" if hybrid_score >= 0.5 else "false_positive",
            "status": "new",
            "packet_metadata": {"packet_size": sample.packet_size},
            "flow_features": {
                "dst_port": sample.dst_port,
                "syn_flag": sample.syn_flag,
                "failed_logins": sample.failed_logins,
                "connection_rate": sample.connection_rate
            }
        }
        
        # Create alert schema for lifecycle processing
        alert_schema = AlertSchema(
            id=0,  # Will be assigned by database
            timestamp=datetime.now(timezone.utc).isoformat(),
            source_ip=alert_data["source_ip"],
            destination_ip=alert_data["dest_ip"],
            classification=label,
            severity=detection_policy.severity_from_score(hybrid_score, label),
            confidence=round(hybrid_score, 3),
            reason=self._human_reason(sample, sig_reason, ml_score, self.use_nsl_kdd_model)
        )
        
        # Process through lifecycle management
        processed_alert, incident = self.lifecycle_manager.process_alert(alert_schema)
        
        if processed_alert is None:
            # Alert was deduplicated
            return None
        
        # Create incident if needed
        if incident:
            # Check if incident already exists in database
            existing_incident = incident_repo.get_incident_by_id(incident.id)
            if not existing_incident:
                incident_data = {
                    "id": incident.id,
                    "source_ip": incident.source_ip,
                    "start_time": incident.start_time,
                    "last_update": incident.last_update,
                    "alert_count": incident.alert_count,
                    "severity_score": incident.severity_score,
                    "attack_types": list(incident.attack_types),
                    "target_ips": list(incident.target_ips),
                    "status": incident.status
                }
                incident_repo.create_incident(incident_data)
            
            alert_data["incident_id"] = incident.id
        
        # Store in database
        try:
            db_alert = alert_repo.create_alert(alert_data)
            
            # Convert database alert to schema
            return AlertSchema(
                id=db_alert.id,
                timestamp=db_alert.timestamp.isoformat(),
                source_ip=db_alert.source_ip,
                destination_ip=db_alert.dest_ip,
                classification=label,
                severity=self._severity(hybrid_score),
                confidence=round(hybrid_score, 3),
                reason=self._human_reason(sample, sig_reason, ml_score, self.use_nsl_kdd_model),
                status=db_alert.status,
                incident_id=db_alert.incident_id
            )
            
        except Exception as e:
            logger.error(f"Failed to store alert in database: {e}")
            return None
    
    def _map_severity_to_score(self, severity: str) -> int:
        """Map severity string to numeric score (1-10)."""
        mapping = {
            "low": 2,
            "medium": 5,
            "high": 7,
            "critical": 10
        }
        return mapping.get(severity, 2)
    
    def get_alerts(self, limit: int = 200, status: Optional[str] = None) -> List[AlertSchema]:
        """Get alerts from database."""
        try:
            db_alerts = alert_repo.get_alerts(limit=limit, status=status)
            
            alerts = []
            for db_alert in db_alerts:
                alerts.append(AlertSchema(
                    id=db_alert.id,
                    timestamp=db_alert.timestamp.isoformat(),
                    source_ip=db_alert.source_ip,
                    destination_ip=db_alert.dest_ip,
                    classification=db_alert.classification,
                    severity=self._map_score_to_severity(db_alert.severity),
                    confidence=db_alert.ml_confidence or 0.0,
                    reason=f"Stored alert from detection engine. Severity score is {db_alert.severity} (1-10 scale).",
                    status=db_alert.status,
                    incident_id=db_alert.incident_id
                ))
            
            return alerts
        except Exception as e:
            logger.error(f"Failed to get alerts: {e}")
            return []
    
    def _map_score_to_severity(self, score: int) -> str:
        """Map numeric score to severity string."""
        if score >= 8:
            return "critical"
        elif score >= 5:
            return "high"
        elif score >= 3:
            return "medium"
        else:
            return "low"
    
    def get_alert_by_id(self, alert_id: int) -> Optional[AlertSchema]:
        """Get specific alert by ID."""
        try:
            db_alert = alert_repo.get_alert_by_id(alert_id)
            if db_alert:
                return AlertSchema(
                    id=db_alert.id,
                    timestamp=db_alert.timestamp.isoformat(),
                    source_ip=db_alert.source_ip,
                    destination_ip=db_alert.dest_ip,
                    classification=db_alert.classification,
                    severity=self._map_score_to_severity(db_alert.severity),
                    confidence=db_alert.ml_confidence or 0.0,
                    reason=f"Stored alert from detection engine. Severity score is {db_alert.severity} (1-10 scale).",
                    status=db_alert.status,
                    incident_id=db_alert.incident_id
                )
        except Exception as e:
            logger.error(f"Failed to get alert {alert_id}: {e}")
        
        return None
    
    def update_alert_status(self, alert_id: int, payload) -> Dict[str, str]:
        """Update alert status in database."""
        try:
            success = alert_repo.update_alert_status(alert_id, payload.status)
            if success:
                return {"message": "status updated"}
            return {"message": "alert not found"}
        except Exception as e:
            logger.error(f"Failed to update alert status: {e}")
            return {"message": "update failed"}
    
    def get_incidents(self) -> List[IncidentSchema]:
        """Get incidents from database."""
        try:
            db_incidents = incident_repo.get_incidents()
            
            incidents = []
            for db_incident in db_incidents:
                incidents.append(IncidentSchema(
                    id=db_incident.id,
                    source_ip=db_incident.source_ip,
                    start_time=db_incident.start_time.isoformat(),
                    last_update=db_incident.last_update.isoformat(),
                    alert_count=db_incident.alert_count,
                    severity_score=db_incident.severity_score,
                    attack_types=db_incident.attack_types or [],
                    target_ips=db_incident.target_ips or [],
                    status=db_incident.status
                ))
            
            return incidents
        except Exception as e:
            logger.error(f"Failed to get incidents: {e}")
            return []
    
    def get_incident(self, incident_id: str) -> Optional[IncidentSchema]:
        """Get specific incident by ID."""
        try:
            db_incident = incident_repo.get_incident_by_id(incident_id)
            if db_incident:
                return IncidentSchema(
                    id=db_incident.id,
                    source_ip=db_incident.source_ip,
                    start_time=db_incident.start_time.isoformat(),
                    last_update=db_incident.last_update.isoformat(),
                    alert_count=db_incident.alert_count,
                    severity_score=db_incident.severity_score,
                    attack_types=db_incident.attack_types or [],
                    target_ips=db_incident.target_ips or [],
                    status=db_incident.status
                )
        except Exception as e:
            logger.error(f"Failed to get incident {incident_id}: {e}")
        
        return None
    
    def resolve_incident(self, payload: IncidentResolution) -> Dict[str, str]:
        """Resolve incident in database."""
        try:
            success = incident_repo.update_incident_status(payload.incident_id, payload.resolution)
            if success:
                return {"message": f"incident {payload.incident_id} resolved"}
            return {"message": "incident not found"}
        except Exception as e:
            logger.error(f"Failed to resolve incident: {e}")
            return {"message": "resolution failed"}
    
    def metrics(self) -> Dict[str, int | float]:
        """Get metrics from database."""
        try:
            # Get alert statistics
            alert_stats = alert_repo.get_alert_statistics()
            
            # Get incident statistics
            incidents = incident_repo.get_incidents()
            total_incidents = len(incidents)
            active_incidents = len([i for i in incidents if i.status == "active"])
            resolved_incidents = len([i for i in incidents if i.status == "resolved"])
            
            # Get lifecycle statistics
            lifecycle_stats = self.lifecycle_manager.get_alert_statistics()
            
            return {
                **alert_stats,
                "total_incidents": total_incidents,
                "active_incidents": active_incidents,
                "resolved_incidents": resolved_incidents,
                "unique_patterns": lifecycle_stats["unique_patterns"],
                "dedup_cache_size": lifecycle_stats["dedup_cache_size"]
            }
        except Exception as e:
            logger.error(f"Failed to get metrics: {e}")
            return {
                "total_alerts": 0,
                "attack_alerts": 0,
                "suspicious_alerts": 0,
                "false_positive_feedback": 0,
                "precision_proxy": 0.0,
                "total_incidents": 0,
                "active_incidents": 0,
                "resolved_incidents": 0,
                "unique_patterns": 0,
                "dedup_cache_size": 0
            }
    
    def apply_feedback(self, payload) -> Dict[str, str]:
        """Apply feedback (simplified for database version)."""
        try:
            # Update alert status based on feedback
            if payload.label == "true_positive":
                status = "confirmed"
            else:
                status = "false_positive"
            
            success = alert_repo.update_alert_status(payload.alert_id, status)
            if success:
                return {"message": "feedback processed"}
            return {"message": "alert not found"}
        except Exception as e:
            logger.error(f"Failed to apply feedback: {e}")
            return {"message": "feedback processing failed"}
    
    def ingest_suricata_events(self, payload) -> Dict[str, int]:
        """Ingest Suricata events (simplified for database version)."""
        generated = 0
        
        for event in payload.events:
            if not isinstance(event, dict):
                continue
            
            # Extract basic event data
            src_ip = event.get("src_ip")
            dest_ip = event.get("dest_ip")
            dest_port = self._extract_port(event)
            
            if not all([src_ip, dest_ip, dest_port]):
                continue
            
            # Create traffic sample
            from .schemas import TrafficSample
            sample = TrafficSample(
                packet_size=payload.default_packet_size,
                dst_port=dest_port,
                syn_flag=self._extract_syn_flag(event),
                failed_logins=payload.default_failed_logins,
                connection_rate=payload.default_connection_rate,
            )
            
            # Analyze and store
            alert = self.analyze(sample, source_ip_override=src_ip, destination_ip_override=dest_ip)
            if alert:
                generated += 1
        
        return {"events_seen": len(payload.events), "alerts_generated": generated}
    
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
