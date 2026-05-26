"""
Alert Lifecycle Management System
Implements deduplication, correlation, severity scoring, and incident grouping
as specified in the system design document (L4: Alert Management Layer).
"""

from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional, Tuple, Set
from dataclasses import dataclass, field
from collections import defaultdict
import hashlib
import logging

from .schemas import Alert

logger = logging.getLogger(__name__)

@dataclass
class Incident:
    """Represents a group of correlated alerts from the same attack campaign."""
    id: str
    source_ip: str
    start_time: datetime
    last_update: datetime
    alert_count: int = 0
    severity_score: float = 0.0
    attack_types: Set[str] = field(default_factory=set)
    target_ips: Set[str] = field(default_factory=set)
    status: str = "active"  # active, resolved, false_positive
    
    def add_alert(self, alert: Alert) -> None:
        """Add an alert to this incident."""
        self.alert_count += 1
        self.last_update = datetime.now(timezone.utc)
        self.attack_types.add(alert.classification)
        self.target_ips.add(alert.destination_ip)
        
        # Update severity score (weighted average)
        severity_weights = {"critical": 10, "high": 7, "medium": 4, "low": 1}
        alert_severity = severity_weights.get(alert.severity, 1)
        self.severity_score = (self.severity_score * (self.alert_count - 1) + alert_severity) / self.alert_count

@dataclass
class AlertPattern:
    """Pattern for alert deduplication."""
    source_ip: str
    destination_ip: str
    alert_type: str
    signature_id: Optional[int] = None
    time_bucket: Optional[str] = None
    
    def get_dedup_key(self) -> str:
        """Generate deduplication key for this pattern."""
        key_parts = [
            self.source_ip,
            self.destination_ip,
            self.alert_type
        ]
        if self.signature_id:
            key_parts.append(str(self.signature_id))
        if self.time_bucket:
            key_parts.append(self.time_bucket)
        
        return hashlib.md5("|".join(key_parts).encode()).hexdigest()

class AlertLifecycleManager:
    """
    Manages alert lifecycle including deduplication, correlation, and incident grouping.
    Implements L4 specifications from the system design document.
    """
    
    def __init__(self, dedup_window_seconds: int = 60, correlation_window_seconds: int = 300):
        self.dedup_window_seconds = dedup_window_seconds
        self.correlation_window_seconds = correlation_window_seconds
        
        # Storage for alert patterns and incidents
        self.alert_patterns: Dict[str, AlertPattern] = {}
        self.dedup_cache: Dict[str, datetime] = {}
        self.incidents: Dict[str, Incident] = {}
        
        # Configuration
        self.severity_weights = {
            "critical": 10,
            "high": 7,
            "medium": 4,
            "low": 1
        }
        
        # Attack type correlation groups
        self.attack_correlation_groups = {
            "scanning": {"scan", "probe", "reconnaissance"},
            "exploitation": {"exploit", "attack", "intrusion"},
            "lateral_movement": {"lateral", "movement", "propagation"},
            "data_exfiltration": {"exfiltration", "data", "theft"},
            "persistence": {"persistence", "backdoor", "implant"}
        }
    
    def process_alert(
        self,
        alert: Alert,
        *,
        dedup_policy: str = "default",
    ) -> Tuple[Alert, Optional[Incident]]:
        """
        Process a new alert through the lifecycle management pipeline.
        Returns (processed_alert, incident) where incident may be None if no correlation.

        dedup_policy:
          - default: 60s window, bucketed keys for attack/suspicious (re-alert ~every 30s)
          - flood: 8s window for volume/heuristic alerts
          - none: no deduplication
        """
        # Step 1: Deduplication
        dedup_result = self._deduplicate_alert(alert, dedup_policy=dedup_policy)
        if dedup_result is None:
            # Alert was deduplicated (suppressed)
            return None, None
        
        # Step 2: Severity scoring
        scored_alert = self._calculate_severity_score(alert)
        
        # Step 3: Correlation and incident grouping
        incident = self._correlate_alert(scored_alert)
        
        return scored_alert, incident
    
    def _deduplicate_alert(self, alert: Alert, *, dedup_policy: str = "default") -> Optional[Alert]:
        """
        Apply deduplication logic to prevent alert floods.
        Returns None if alert should be suppressed, otherwise returns the alert.
        """
        if dedup_policy == "none":
            return alert

        current_time = datetime.now(timezone.utc)
        window = self.dedup_window_seconds
        if dedup_policy == "flood":
            window = 8

        time_bucket: Optional[str] = None
        if dedup_policy == "default" and alert.classification in ("attack", "suspicious"):
            # Re-allow alerts for the same pattern every ~30s during sustained attacks
            time_bucket = str(int(current_time.timestamp()) // 30)

        # Create alert pattern for deduplication
        pattern = AlertPattern(
            source_ip=alert.source_ip,
            destination_ip=alert.destination_ip,
            alert_type=alert.classification,
            signature_id=self._extract_signature_id(alert),
            time_bucket=time_bucket,
        )
        
        dedup_key = pattern.get_dedup_key()
        
        # Check if we've seen this pattern recently
        if dedup_key in self.dedup_cache:
            last_seen = self.dedup_cache[dedup_key]
            time_diff = (current_time - last_seen).total_seconds()
            
            if time_diff < window:
                # Suppress duplicate alert
                logger.debug(f"Suppressed duplicate alert: {dedup_key} (seen {time_diff}s ago)")
                return None
        
        # Update dedup cache
        self.dedup_cache[dedup_key] = current_time
        self.alert_patterns[dedup_key] = pattern
        
        # Clean old entries from dedup cache
        self._cleanup_dedup_cache(current_time)
        
        return alert
    
    def _calculate_severity_score(self, alert: Alert) -> Alert:
        """
        Calculate comprehensive severity score combining multiple factors.
        Returns alert with updated severity and confidence.
        """
        base_severity = self.severity_weights.get(alert.severity, 1)
        
        # Factor 1: ML confidence
        ml_factor = alert.confidence
        
        # Factor 2: Time of day (attacks more likely off-hours)
        current_hour = datetime.now(timezone.utc).hour
        time_factor = 1.2 if current_hour in [22, 23, 0, 1, 2, 3, 4, 5] else 1.0
        
        # Factor 3: Source IP reputation (simplified)
        reputation_factor = self._get_source_reputation_factor(alert.source_ip)
        
        # Factor 4: Destination importance (simplified)
        importance_factor = self._get_destination_importance_factor(alert.destination_ip)
        
        # Calculate composite severity score
        composite_score = base_severity * ml_factor * time_factor * reputation_factor * importance_factor
        
        # Map back to severity levels
        if composite_score >= 8.0:
            new_severity = "critical"
        elif composite_score >= 5.0:
            new_severity = "high"
        elif composite_score >= 3.0:
            new_severity = "medium"
        else:
            new_severity = "low"
        
        # Update alert
        alert.severity = new_severity
        alert.reason += f" Correlated risk score after context weighting: {composite_score:.2f}."
        
        return alert
    
    def _correlate_alert(self, alert: Alert) -> Optional[Incident]:
        """
        Correlate alert with existing incidents or create new incident.
        Returns the incident this alert belongs to.
        """
        current_time = datetime.now(timezone.utc)
        
        # Look for existing incidents from the same source IP
        for incident_id, incident in self.incidents.items():
            if (incident.source_ip == alert.source_ip and 
                incident.status == "active" and
                (current_time - incident.last_update).total_seconds() < self.correlation_window_seconds):
                
                # Add alert to existing incident
                incident.add_alert(alert)
                logger.debug(f"Correlated alert to incident {incident_id}")
                return incident
        
        # No existing incident found, create new one
        incident_id = self._generate_incident_id(alert.source_ip, alert.destination_ip)
        new_incident = Incident(
            id=incident_id,
            source_ip=alert.source_ip,
            start_time=current_time,
            last_update=current_time
        )
        new_incident.add_alert(alert)
        
        self.incidents[incident_id] = new_incident
        logger.info(f"Created new incident {incident_id} for {alert.source_ip}")
        
        return new_incident
    
    def _extract_signature_id(self, alert: Alert) -> Optional[int]:
        """Extract signature ID from alert reason if available."""
        try:
            # Parse reason field for signature information
            if "signature=" in alert.reason:
                # This is a simplified extraction - in production, you'd parse more carefully
                return hash(alert.reason) % 1000000  # Mock signature ID
        except Exception:
            pass
        return None
    
    def _get_source_reputation_factor(self, source_ip: str) -> float:
        """
        Calculate source IP reputation factor.
        Returns multiplier based on IP characteristics.
        """
        # Simplified reputation scoring
        if source_ip.startswith(("10.", "192.168.", "172.")):
            # Internal IP - lower suspicion
            return 0.8
        elif source_ip.startswith(("127.", "169.254.")):
            # Loopback/link-local - very low suspicion
            return 0.5
        else:
            # External IP - higher suspicion
            return 1.2
    
    def _get_destination_importance_factor(self, dest_ip: str) -> float:
        """
        Calculate destination importance factor.
        Returns multiplier based on target criticality.
        """
        # Simplified importance scoring
        critical_services = {22, 23, 3389, 445, 21}  # SSH, Telnet, RDP, SMB, FTP
        
        # Extract port from destination if available (simplified)
        if any(service in str(dest_ip) for service in ["22", "23", "3389", "445", "21"]):
            return 1.3  # Critical service
        else:
            return 1.0  # Normal importance
    
    def _generate_incident_id(self, source_ip: str, dest_ip: str) -> str:
        """Generate unique incident ID."""
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        ip_hash = hashlib.md5(f"{source_ip}_{dest_ip}".encode()).hexdigest()[:8]
        return f"INC_{timestamp}_{ip_hash}"
    
    def _cleanup_dedup_cache(self, current_time: datetime) -> None:
        """Remove old entries from deduplication cache."""
        cutoff_time = current_time - timedelta(seconds=self.dedup_window_seconds * 2)
        
        expired_keys = [
            key for key, timestamp in self.dedup_cache.items()
            if timestamp < cutoff_time
        ]
        
        for key in expired_keys:
            del self.dedup_cache[key]
            if key in self.alert_patterns:
                del self.alert_patterns[key]
    
    def get_active_incidents(self) -> List[Incident]:
        """Get all active incidents."""
        return [incident for incident in self.incidents.values() if incident.status == "active"]
    
    def resolve_incident(self, incident_id: str, resolution: str = "resolved") -> bool:
        """Mark an incident as resolved."""
        if incident_id in self.incidents:
            self.incidents[incident_id].status = resolution
            logger.info(f"Resolved incident {incident_id} with status: {resolution}")
            return True
        return False
    
    def get_incident_summary(self) -> Dict[str, int]:
        """Get summary of all incidents."""
        total = len(self.incidents)
        active = len([i for i in self.incidents.values() if i.status == "active"])
        resolved = len([i for i in self.incidents.values() if i.status == "resolved"])
        false_positive = len([i for i in self.incidents.values() if i.status == "false_positive"])
        
        return {
            "total_incidents": total,
            "active_incidents": active,
            "resolved_incidents": resolved,
            "false_positive_incidents": false_positive
        }
    
    def get_alert_statistics(self) -> Dict[str, int]:
        """Get alert processing statistics."""
        return {
            "unique_patterns": len(self.alert_patterns),
            "dedup_cache_size": len(self.dedup_cache),
            "total_incidents": len(self.incidents),
            "active_incidents": len(self.get_active_incidents())
        }
