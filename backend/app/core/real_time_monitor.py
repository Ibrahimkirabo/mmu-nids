#!/usr/bin/env python3
"""
NIDS Real-Time Alert Monitor
Background service for monitoring and generating real-time alerts.
"""

import time
import random
import threading
from datetime import datetime
from typing import Dict, List
import logging

from .memory_service import InMemoryNIDSService
from .schemas import TrafficSample

logger = logging.getLogger(__name__)

class RealTimeMonitor:
    """Real-time monitoring and alert generation."""
    
    def __init__(self, service: InMemoryNIDSService):
        self.service = service
        self.monitoring = False
        self.monitor_thread = None
        self.alert_callbacks = []
        
        # Attack patterns for simulation
        self.attack_patterns = {
            "brute_force_ssh": {
                "sample": {"packet_size": 100, "dst_port": 22, "syn_flag": 1, "failed_logins": 5, "connection_rate": 200},
                "probability": 0.1,
                "source_ips": ["192.168.100.50", "203.0.113.10", "198.51.100.25"]
            },
            "port_scan": {
                "sample": {"packet_size": 80, "dst_port": 80, "syn_flag": 1, "failed_logins": 0, "connection_rate": 100},
                "probability": 0.15,
                "source_ips": ["10.0.0.50", "172.16.1.100"]
            },
            "ddos_attempt": {
                "sample": {"packet_size": 60, "dst_port": 443, "syn_flag": 1, "failed_logins": 0, "connection_rate": 500},
                "probability": 0.05,
                "source_ips": ["203.0.113.0/24"]
            },
            "malware_c2": {
                "sample": {"packet_size": 120, "dst_port": 443, "syn_flag": 0, "failed_logins": 0, "connection_rate": 50},
                "probability": 0.08,
                "source_ips": ["198.51.100.75"]
            }
        }
    
    def start_monitoring(self):
        """Start real-time monitoring."""
        if self.monitoring:
            logger.warning("Monitoring already started")
            return
        
        self.monitoring = True
        self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.monitor_thread.start()
        logger.info("Real-time monitoring started")
    
    def stop_monitoring(self):
        """Stop real-time monitoring."""
        self.monitoring = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        logger.info("Real-time monitoring stopped")
    
    def _monitor_loop(self):
        """Main monitoring loop."""
        while self.monitoring:
            try:
                # Generate random traffic patterns
                self._generate_random_traffic()
                
                # Check for attack patterns
                self._simulate_attack_patterns()
                
                # Sleep for monitoring interval
                time.sleep(random.randint(5, 15))
                
            except Exception as e:
                logger.error(f"Monitor loop error: {e}")
                time.sleep(5)
    
    def _generate_random_traffic(self):
        """Generate random normal traffic."""
        # 80% chance of normal traffic
        if random.random() < 0.8:
            normal_patterns = [
                {"packet_size": 120, "dst_port": 80, "syn_flag": 0, "failed_logins": 0, "connection_rate": 25},
                {"packet_size": 150, "dst_port": 443, "syn_flag": 0, "failed_logins": 0, "connection_rate": 30},
                {"packet_size": 100, "dst_port": 53, "syn_flag": 0, "failed_logins": 0, "connection_rate": 10},
                {"packet_size": 80, "dst_port": 25, "syn_flag": 0, "failed_logins": 0, "connection_rate": 5}
            ]
            
            pattern = random.choice(normal_patterns)
            sample = TrafficSample(**pattern)
            
            # Add some randomness
            sample.packet_size += random.randint(-20, 20)
            sample.connection_rate += random.randint(-5, 10)
            
            alert = self.service.analyze(sample)
            if alert:
                self._notify_alert(alert, "normal_traffic")
    
    def _simulate_attack_patterns(self):
        """Simulate various attack patterns."""
        for attack_name, attack_config in self.attack_patterns.items():
            if random.random() < attack_config["probability"]:
                # Choose random source IP
                source_ip = random.choice(attack_config["source_ips"])
                
                # Create attack sample
                sample_data = attack_config["sample"].copy()
                sample = TrafficSample(**sample_data)
                
                # Add some variation
                sample.failed_logins += random.randint(-2, 3)
                sample.connection_rate += random.randint(-50, 100)
                
                # Analyze the attack traffic
                alert = self.service.analyze(sample, source_ip_override=source_ip)
                
                if alert:
                    self._notify_alert(alert, attack_name)
                    logger.info(f"Simulated {attack_name} attack from {source_ip}")
    
    def _notify_alert(self, alert, context):
        """Notify callbacks about new alert."""
        notification = {
            "alert": alert,
            "context": context,
            "timestamp": datetime.now().isoformat()
        }
        
        for callback in self.alert_callbacks:
            try:
                callback(notification)
            except Exception as e:
                logger.error(f"Alert callback error: {e}")
    
    def add_alert_callback(self, callback):
        """Add callback for alert notifications."""
        self.alert_callbacks.append(callback)
    
    def get_monitoring_status(self) -> Dict:
        """Get current monitoring status."""
        return {
            "monitoring": self.monitoring,
            "uptime": time.time() if self.monitoring else 0,
            "callbacks_registered": len(self.alert_callbacks)
        }

class ThreatIntelligence:
    """Threat intelligence integration."""
    
    def __init__(self):
        self.malicious_ips = [
            "192.168.100.50",
            "203.0.113.10", 
            "198.51.100.25",
            "10.0.0.50"
        ]
        self.suspicious_domains = [
            "malicious.example.com",
            "c2.badactor.net",
            "phishing.scam.site"
        ]
        self.threat_feeds = 5
    
    def check_ip_reputation(self, ip: str) -> Dict:
        """Check IP reputation against threat feeds."""
        is_malicious = ip in self.malicious_ips
        confidence = 0.9 if is_malicious else 0.1
        
        return {
            "ip": ip,
            "malicious": is_malicious,
            "confidence": confidence,
            "source": "internal_threat_feed",
            "last_seen": datetime.now().isoformat() if is_malicious else None
        }
    
    def get_threat_summary(self) -> Dict:
        """Get threat intelligence summary."""
        return {
            "malicious_ips_count": len(self.malicious_ips),
            "suspicious_domains_count": len(self.suspicious_domains),
            "active_threat_feeds": self.threat_feeds,
            "last_update": datetime.now().isoformat(),
            "threat_level": "elevated" if len(self.malicious_ips) > 2 else "normal"
        }

# Global instances
real_time_monitor = None
threat_intelligence = ThreatIntelligence()

def initialize_monitoring(service: InMemoryNIDSService):
    """Initialize real-time monitoring."""
    global real_time_monitor
    real_time_monitor = RealTimeMonitor(service)
    real_time_monitor.start_monitoring()
    return real_time_monitor

def get_monitor() -> RealTimeMonitor:
    """Get monitor instance."""
    return real_time_monitor
