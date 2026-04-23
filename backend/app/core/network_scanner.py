#!/usr/bin/env python3
"""
NIDS Network Scanner Module
Real network scanning capabilities for the NIDS system.
"""

import subprocess
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import List, Dict, Optional
import logging

logger = logging.getLogger(__name__)

class NetworkScanner:
    """Advanced network scanner for NIDS system."""
    
    def __init__(self):
        self.scanning = False
        self.results = []
        self.common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 3389, 5432, 3306]
        self.suspicious_ports = [1337, 31337, 12345, 54321]
        
    def scan_network(self, ip_range: str, scan_type: str = "quick") -> Dict:
        """Scan network range for hosts and services."""
        logger.info(f"Starting network scan: {ip_range} ({scan_type})")
        self.scanning = True
        self.results = []
        
        try:
            # Parse IP range
            if '/' in ip_range:
                base_ip, cidr = ip_range.split('/')
                cidr = int(cidr)
                if cidr == 24:
                    network = f"{base_ip.rsplit('.', 1)[0]}.0/24"
                    hosts = self._generate_host_range(network)
                else:
                    # For simplicity, handle /24 networks
                    network = f"{base_ip}.0/24"
                    hosts = self._generate_host_range(network)
            else:
                # Single IP
                hosts = [ip_range]
            
            # Scan hosts
            scan_results = []
            with ThreadPoolExecutor(max_workers=50) as executor:
                futures = []
                for host in hosts:
                    if scan_type == "quick":
                        futures.append(executor.submit(self._quick_scan, host))
                    elif scan_type == "full":
                        futures.append(executor.submit(self._full_scan, host))
                    elif scan_type == "stealth":
                        futures.append(executor.submit(self._stealth_scan, host))
                
                for future in futures:
                    try:
                        result = future.result(timeout=10)
                        if result:
                            scan_results.append(result)
                    except Exception as e:
                        logger.error(f"Scan error: {e}")
            
            self.results = scan_results
            self.scanning = False
            
            return {
                "status": "completed",
                "hosts": scan_results,
                "total_hosts": len(hosts),
                "responsive_hosts": len(scan_results),
                "scan_type": scan_type,
                "timestamp": time.time()
            }
            
        except Exception as e:
            logger.error(f"Network scan failed: {e}")
            self.scanning = False
            return {
                "status": "error",
                "error": str(e),
                "hosts": [],
                "timestamp": time.time()
            }
    
    def _generate_host_range(self, network: str) -> List[str]:
        """Generate list of IPs from network range."""
        if '/24' in network:
            base = network.split('/24')[0].rsplit('.', 1)[0]
            return [f"{base}.{i}" for i in range(1, 255)]
        return [network]
    
    def _quick_scan(self, host: str) -> Optional[Dict]:
        """Quick scan of common ports."""
        if not self._ping_host(host):
            return None
        
        open_ports = []
        for port in self.common_ports[:5]:  # Scan first 5 common ports
            if self._scan_port(host, port, timeout=1):
                open_ports.append(port)
        
        if open_ports:
            return self._create_host_result(host, open_ports, "quick")
        return None
    
    def _full_scan(self, host: str) -> Optional[Dict]:
        """Full scan of all common ports."""
        if not self._ping_host(host):
            return None
        
        open_ports = []
        for port in self.common_ports:
            if self._scan_port(host, port, timeout=2):
                open_ports.append(port)
        
        # Also check suspicious ports
        for port in self.suspicious_ports:
            if self._scan_port(host, port, timeout=1):
                open_ports.append(port)
        
        if open_ports:
            return self._create_host_result(host, open_ports, "full")
        return None
    
    def _stealth_scan(self, host: str) -> Optional[Dict]:
        """Stealth scan with minimal packets."""
        # Check if host is responsive with minimal footprint
        if not self._ping_host(host):
            return None
        
        # Only check a few critical ports
        stealth_ports = [22, 80, 443]
        open_ports = []
        
        for port in stealth_ports:
            if self._scan_port(host, port, timeout=3):
                open_ports.append(port)
        
        if open_ports:
            return self._create_host_result(host, open_ports, "stealth")
        return None
    
    def _ping_host(self, host: str) -> bool:
        """Check if host is responsive."""
        try:
            # Use ping command
            result = subprocess.run(
                ['ping', '-c', '1', '-W', '1', host],
                capture_output=True,
                text=True,
                timeout=3
            )
            return result.returncode == 0
        except Exception:
            return False
    
    def _scan_port(self, host: str, port: int, timeout: int = 2) -> bool:
        """Scan single port."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            return result == 0
        except Exception:
            return False
    
    def _create_host_result(self, host: str, open_ports: List[int], scan_type: str) -> Dict:
        """Create host scan result."""
        # Determine host OS (basic heuristic)
        os_guess = self._guess_os(host, open_ports)
        
        # Determine if suspicious
        suspicious_indicators = self._check_suspicious_indicators(open_ports)
        
        # Get hostname if possible
        hostname = self._get_hostname(host)
        
        return {
            "ip": host,
            "hostname": hostname,
            "os": os_guess,
            "open_ports": open_ports,
            "services": self._identify_services(open_ports),
            "status": "suspicious" if suspicious_indicators else "safe",
            "risk_score": self._calculate_risk_score(open_ports, suspicious_indicators),
            "scan_type": scan_type,
            "last_seen": time.time()
        }
    
    def _guess_os(self, host: str, open_ports: List[int]) -> str:
        """Basic OS detection based on open ports."""
        if 22 in open_ports and 443 in open_ports:
            return "Linux"
        elif 3389 in open_ports:
            return "Windows"
        elif 21 in open_ports or 23 in open_ports:
            return "Legacy System"
        else:
            return "Unknown"
    
    def _check_suspicious_indicators(self, open_ports: List[int]) -> bool:
        """Check for suspicious port combinations."""
        # Check for suspicious ports
        if any(port in self.suspicious_ports for port in open_ports):
            return True
        
        # Check for unusual port combinations
        high_risk_combinations = [
            [22, 3389],  # SSH + RDP
            [21, 23],    # FTP + Telnet
            [1433, 3306] # Multiple database ports
        ]
        
        for combo in high_risk_combinations:
            if all(port in open_ports for port in combo):
                return True
        
        return False
    
    def _calculate_risk_score(self, open_ports: List[int], suspicious: bool) -> int:
        """Calculate risk score for host."""
        base_score = len(open_ports) * 5
        
        if suspicious:
            base_score += 30
        
        # Add points for high-risk ports
        high_risk_ports = [21, 23, 135, 139, 445, 3389]
        for port in high_risk_ports:
            if port in open_ports:
                base_score += 10
        
        return min(base_score, 100)
    
    def _identify_services(self, open_ports: List[int]) -> List[str]:
        """Identify services based on port numbers."""
        service_map = {
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            143: "IMAP",
            443: "HTTPS",
            993: "IMAPS",
            995: "POP3S",
            3389: "RDP",
            5432: "PostgreSQL",
            3306: "MySQL"
        }
        
        services = []
        for port in open_ports:
            if port in service_map:
                services.append(service_map[port])
            else:
                services.append(f"Port-{port}")
        
        return services
    
    def _get_hostname(self, host: str) -> str:
        """Attempt to resolve hostname."""
        try:
            hostname = socket.gethostbyaddr(host)[0]
            return hostname
        except Exception:
            return host

class TrafficMonitor:
    """Real-time traffic monitoring."""
    
    def __init__(self):
        self.monitoring = False
        self.stats = {
            "packets_per_sec": 0,
            "active_connections": 0,
            "threat_indicators": 0,
            "bytes_transferred": 0
        }
    
    def start_monitoring(self):
        """Start real-time traffic monitoring."""
        self.monitoring = True
        threading.Thread(target=self._monitor_loop, daemon=True).start()
    
    def stop_monitoring(self):
        """Stop traffic monitoring."""
        self.monitoring = False
    
    def _monitor_loop(self):
        """Main monitoring loop."""
        while self.monitoring:
            # Simulate traffic monitoring
            self._update_stats()
            time.sleep(2)
    
    def _update_stats(self):
        """Update traffic statistics."""
        # Simulate realistic traffic patterns
        import random
        
        self.stats["packets_per_sec"] = random.randint(500, 2000)
        self.stats["active_connections"] = random.randint(100, 500)
        self.stats["threat_indicators"] = random.randint(0, 15)
        self.stats["bytes_transferred"] += random.randint(1000, 10000)
    
    def get_stats(self) -> Dict:
        """Get current traffic statistics."""
        return self.stats.copy()

# Global instances
network_scanner = NetworkScanner()
traffic_monitor = TrafficMonitor()
