#!/usr/bin/env python3
"""
Enhanced Alert System with Sound Notifications and Protocol Detection
"""

import logging
import json
from datetime import datetime
from typing import Dict, List, Optional
from enum import Enum
from dataclasses import dataclass, asdict

logger = logging.getLogger(__name__)

class AlertSeverity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class AlertType(Enum):
    ATTACK = "attack"
    SUSPICIOUS = "suspicious"
    SCAN = "scan"
    DDOS = "ddos"
    BRUTE_FORCE = "brute_force"
    INTRUSION = "intrusion"

class Protocol(Enum):
    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"
    HTTP = "http"
    HTTPS = "https"
    FTP = "ftp"
    SSH = "ssh"
    DNS = "dns"
    SMTP = "smtp"
    UNKNOWN = "unknown"

@dataclass
class EnhancedAlert:
    id: str
    timestamp: datetime
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: Protocol
    alert_type: AlertType
    severity: AlertSeverity
    confidence: float
    description: str
    details: Dict
    is_resolved: bool = False
    resolved_at: Optional[datetime] = None
    resolved_by: Optional[str] = None
    sound_played: bool = False
    attack_signature: Optional[str] = None
    packet_data: Optional[Dict] = None

class AlertSoundManager:
    """Manages alert sound notifications"""
    
    def __init__(self):
        self.sound_enabled = True
        self.last_sound_time = {}
        self.sound_cooldown = 5  # seconds
        
        # Sound file paths (would be actual audio files)
        self.sounds = {
            AlertSeverity.LOW: "/static/sounds/alert_low.mp3",
            AlertSeverity.MEDIUM: "/static/sounds/alert_medium.mp3",
            AlertSeverity.HIGH: "/static/sounds/alert_high.mp3",
            AlertSeverity.CRITICAL: "/static/sounds/alert_critical.mp3"
        }
    
    def should_play_sound(self, alert: EnhancedAlert) -> bool:
        """Check if sound should be played for this alert"""
        if not self.sound_enabled:
            return False
        
        # Check cooldown to prevent sound spam
        alert_key = f"{alert.severity.value}_{alert.source_ip}"
        current_time = datetime.now().timestamp()
        
        if alert_key in self.last_sound_time:
            if current_time - self.last_sound_time[alert_key] < self.sound_cooldown:
                return False
        
        return True
    
    def get_sound_for_alert(self, alert: EnhancedAlert) -> Optional[str]:
        """Get the appropriate sound file for an alert"""
        if not self.should_play_sound(alert):
            return None
        
        sound_file = self.sounds.get(alert.severity)
        if sound_file:
            # Update last sound time
            alert_key = f"{alert.severity.value}_{alert.source_ip}"
            self.last_sound_time[alert_key] = datetime.now().timestamp()
            alert.sound_played = True
        
        return sound_file
    
    def toggle_sound(self, enabled: bool) -> None:
        """Toggle sound notifications on/off"""
        self.sound_enabled = enabled
        logger.info(f"Sound notifications {'enabled' if enabled else 'disabled'}")

class EnhancedAlertManager:
    """Enhanced alert manager with protocol detection and sound notifications"""
    
    def __init__(self):
        self.alerts: List[EnhancedAlert] = []
        self.sound_manager = AlertSoundManager()
        self.alert_id_counter = 1000
        
    def detect_protocol(self, port: int, packet_data: Dict = None) -> Protocol:
        """Detect protocol based on port and packet data"""
        # Common port mappings
        port_protocols = {
            20: Protocol.FTP, 21: Protocol.FTP,
            22: Protocol.SSH,
            25: Protocol.SMTP,
            53: Protocol.DNS,
            80: Protocol.HTTP,
            110: Protocol.POP3,
            143: Protocol.IMAP,
            443: Protocol.HTTPS,
            993: Protocol.IMAPS,
            995: Protocol.POP3S
        }
        
        # Check if port matches known protocol
        if port in port_protocols:
            return port_protocols[port]
        
        # Check packet data for protocol signatures
        if packet_data:
            payload = packet_data.get('payload', '')
            if b'HTTP' in payload.encode():
                return Protocol.HTTP
            elif b'SSH' in payload.encode():
                return Protocol.SSH
            elif b'DNS' in payload.encode():
                return Protocol.DNS
        
        # Default to TCP/UDP based on context
        return Protocol.TCP
    
    def determine_severity(self, alert_type: AlertType, confidence: float, 
                          source_ip: str, destination_port: int) -> AlertSeverity:
        """Determine alert severity based on various factors"""
        
        # Base severity by alert type
        base_severity = {
            AlertType.ATTACK: AlertSeverity.HIGH,
            AlertType.SUSPICIOUS: AlertSeverity.MEDIUM,
            AlertType.SCAN: AlertSeverity.LOW,
            AlertType.DDOS: AlertSeverity.CRITICAL,
            AlertType.BRUTE_FORCE: AlertSeverity.HIGH,
            AlertType.INTRUSION: AlertSeverity.CRITICAL
        }.get(alert_type, AlertSeverity.MEDIUM)
        
        # Adjust based on confidence
        if confidence > 0.9:
            # High confidence increases severity
            if base_severity == AlertSeverity.MEDIUM:
                base_severity = AlertSeverity.HIGH
            elif base_severity == AlertSeverity.LOW:
                base_severity = AlertSeverity.MEDIUM
        elif confidence < 0.5:
            # Low confidence decreases severity
            if base_severity == AlertSeverity.HIGH:
                base_severity = AlertSeverity.MEDIUM
            elif base_severity == AlertSeverity.MEDIUM:
                base_severity = AlertSeverity.LOW
        
        # Adjust based on target importance
        critical_ports = [22, 3389, 1433, 3306, 5432]  # SSH, RDP, DB ports
        if destination_port in critical_ports and base_severity != AlertSeverity.CRITICAL:
            base_severity = AlertSeverity.HIGH
        
        return base_severity
    
    def create_alert(self, source_ip: str, destination_ip: str,
                    source_port: int, destination_port: int,
                    alert_type: AlertType, confidence: float,
                    description: str, details: Dict = None,
                    packet_data: Dict = None) -> EnhancedAlert:
        """Create a new enhanced alert"""
        
        # Detect protocol
        protocol = self.detect_protocol(destination_port, packet_data)
        
        # Determine severity
        severity = self.determine_severity(
            alert_type, confidence, source_ip, destination_port
        )
        
        # Create alert
        alert = EnhancedAlert(
            id=f"ALERT_{self.alert_id_counter:06d}",
            timestamp=datetime.now(),
            source_ip=source_ip,
            destination_ip=destination_ip,
            source_port=source_port,
            destination_port=destination_port,
            protocol=protocol,
            alert_type=alert_type,
            severity=severity,
            confidence=confidence,
            description=description,
            details=details or {},
            packet_data=packet_data
        )
        
        # Add to alerts list
        self.alerts.append(alert)
        self.alert_id_counter += 1
        
        # Log alert
        logger.warning(f"New {severity.value} alert: {alert.id} - {description}")
        
        return alert
    
    def get_alert_sound(self, alert: EnhancedAlert) -> Optional[str]:
        """Get sound file for alert notification"""
        return self.sound_manager.get_sound_for_alert(alert)
    
    def get_recent_alerts(self, limit: int = 50) -> List[EnhancedAlert]:
        """Get recent alerts"""
        return sorted(self.alerts, key=lambda x: x.timestamp, reverse=True)[:limit]
    
    def get_alerts_by_severity(self, severity: AlertSeverity) -> List[EnhancedAlert]:
        """Get alerts by severity level"""
        return [alert for alert in self.alerts if alert.severity == severity]
    
    def get_unresolved_alerts(self) -> List[EnhancedAlert]:
        """Get unresolved alerts"""
        return [alert for alert in self.alerts if not alert.is_resolved]
    
    def resolve_alert(self, alert_id: str, resolved_by: str = "system") -> bool:
        """Mark an alert as resolved"""
        for alert in self.alerts:
            if alert.id == alert_id:
                alert.is_resolved = True
                alert.resolved_at = datetime.now()
                alert.resolved_by = resolved_by
                logger.info(f"Alert {alert_id} resolved by {resolved_by}")
                return True
        return False
    
    def get_alert_statistics(self) -> Dict:
        """Get alert statistics"""
        total_alerts = len(self.alerts)
        unresolved_alerts = len(self.get_unresolved_alerts())
        
        severity_counts = {}
        for severity in AlertSeverity:
            severity_counts[severity.value] = len(self.get_alerts_by_severity(severity))
        
        protocol_counts = {}
        for protocol in Protocol:
            protocol_counts[protocol.value] = len([
                alert for alert in self.alerts if alert.protocol == protocol
            ])
        
        return {
            'total_alerts': total_alerts,
            'unresolved_alerts': unresolved_alerts,
            'severity_breakdown': severity_counts,
            'protocol_breakdown': protocol_counts,
            'recent_alerts': len(self.get_recent_alerts(24))  # Last 24 hours
        }
    
    def to_dict(self, alert: EnhancedAlert) -> Dict:
        """Convert alert to dictionary for JSON serialization"""
        data = asdict(alert)
        data['timestamp'] = alert.timestamp.isoformat()
        data['severity'] = alert.severity.value
        data['alert_type'] = alert.alert_type.value
        data['protocol'] = alert.protocol.value
        if alert.resolved_at:
            data['resolved_at'] = alert.resolved_at.isoformat()
        return data

# Global instance
alert_manager = EnhancedAlertManager()

def get_alert_manager() -> EnhancedAlertManager:
    """Get the global alert manager instance"""
    return alert_manager
