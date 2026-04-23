#!/usr/bin/env python3
"""
Real Network Detection Module
Implements actual hardware detection for Ethernet and wireless interfaces
"""

import subprocess
import re
import json
import logging
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

@dataclass
class NetworkInterface:
    name: str
    type: str  # 'ethernet' or 'wireless'
    status: str  # 'up', 'down', 'connected', 'disconnected'
    mac_address: str
    ip_address: Optional[str] = None
    gateway: Optional[str] = None
    connected_device: Optional[str] = None
    signal_strength: Optional[str] = None
    connected_network: Optional[str] = None

class RealNetworkDetector:
    """Real hardware network detection using system commands"""
    
    def __init__(self):
        self.interfaces = {}
        self.cable_status_cache = {}
        
    def get_all_interfaces(self) -> List[NetworkInterface]:
        """Get all network interfaces with real hardware detection"""
        interfaces = []
        
        # Get interfaces using ip command
        try:
            result = subprocess.run(['ip', 'link', 'show'], capture_output=True, text=True)
            interfaces_data = self._parse_ip_link_output(result.stdout)
            
            for iface_name, iface_info in interfaces_data.items():
                # Skip loopback interface
                if iface_name == 'lo':
                    continue
                    
                # Determine interface type
                iface_type = self._determine_interface_type(iface_name)
                
                # Get detailed interface information
                detailed_info = self._get_interface_details(iface_name, iface_type)
                
                interfaces.append(NetworkInterface(
                    name=iface_name,
                    type=iface_type,
                    status=detailed_info.get('status', 'down'),
                    mac_address=detailed_info.get('mac', ''),
                    ip_address=detailed_info.get('ip'),
                    gateway=detailed_info.get('gateway'),
                    connected_device=detailed_info.get('connected_device'),
                    signal_strength=detailed_info.get('signal_strength'),
                    connected_network=detailed_info.get('connected_network')
                ))
                
        except Exception as e:
            logger.error(f"Error getting network interfaces: {e}")
            
        return interfaces
    
    def _parse_ip_link_output(self, output: str) -> Dict[str, Dict]:
        """Parse ip link show output"""
        interfaces = {}
        current_iface = None
        
        for line in output.split('\n'):
            if line.strip():
                # Interface line
                if ': ' in line and not line.strip().startswith(' '):
                    parts = line.split(': ')
                    if len(parts) >= 2:
                        iface_num = parts[0].strip()
                        iface_name = parts[1].split('@')[0]  # Remove @ifname part
                        current_iface = iface_name
                        interfaces[current_iface] = {
                            'number': iface_num,
                            'state': 'DOWN' if 'DOWN' in line.upper() else 'UP'
                        }
                # Details line
                elif current_iface and line.strip().startswith('    '):
                    if 'link/ether' in line:
                        mac = line.split('link/ether ')[1].split()[0]
                        interfaces[current_iface]['mac'] = mac
                    elif 'inet ' in line:
                        ip = line.split('inet ')[1].split()[0]
                        interfaces[current_iface]['ip'] = ip
                        
        return interfaces
    
    def _determine_interface_type(self, interface_name: str) -> str:
        """Determine if interface is Ethernet or wireless"""
        # Check interface name patterns
        if interface_name.startswith(('eth', 'en', 'eno', 'enp')):
            return 'ethernet'
        elif interface_name.startswith(('wl', 'wlan', 'wlp')):
            return 'wireless'
        
        # Use /sys/class/net to determine type
        try:
            wireless_path = f"/sys/class/net/{interface_name}/wireless"
            if Path(wireless_path).exists():
                return 'wireless'
        except:
            pass
            
        # Default to ethernet for unknown interfaces
        return 'ethernet'
    
    def _get_interface_details(self, interface_name: str, iface_type: str) -> Dict:
        """Get detailed information about an interface"""
        details = {}
        
        # Get IP address
        try:
            result = subprocess.run(['ip', 'addr', 'show', interface_name], capture_output=True, text=True)
            ip_match = re.search(r'inet (\d+\.\d+\.\d+\.\d+)', result.stdout)
            if ip_match:
                details['ip'] = ip_match.group(1)
        except:
            pass
        
        # Get gateway
        try:
            result = subprocess.run(['ip', 'route', 'show', 'default'], capture_output=True, text=True)
            if interface_name in result.stdout:
                gateway_match = re.search(r'default via (\d+\.\d+\.\d+\.\d+)', result.stdout)
                if gateway_match:
                    details['gateway'] = gateway_match.group(1)
        except:
            pass
        
        # Interface-specific detection
        if iface_type == 'ethernet':
            details.update(self._detect_ethernet_details(interface_name))
        elif iface_type == 'wireless':
            details.update(self._detect_wireless_details(interface_name))
        
        return details
    
    def _detect_ethernet_details(self, interface_name: str) -> Dict:
        """Detect Ethernet-specific details"""
        details = {}
        
        # Check cable status using /sys/class/net
        try:
            carrier_path = f"/sys/class/net/{interface_name}/carrier"
            if Path(carrier_path).exists():
                with open(carrier_path, 'r') as f:
                    carrier = f.read().strip()
                    details['status'] = 'connected' if carrier == '1' else 'disconnected'
            else:
                details['status'] = 'unknown'
        except:
            details['status'] = 'unknown'
        
        # Detect connected device using ARP table
        if details.get('status') == 'connected':
            connected_device = self._detect_connected_device(interface_name)
            details['connected_device'] = connected_device
        
        return details
    
    def _detect_wireless_details(self, interface_name: str) -> Dict:
        """Detect wireless-specific details"""
        details = {}
        
        # Check if wireless interface is up using multiple methods
        interface_up = False
        
        # Method 1: Check operstate
        try:
            operstate_path = f"/sys/class/net/{interface_name}/operstate"
            if Path(operstate_path).exists():
                with open(operstate_path, 'r') as f:
                    operstate = f.read().strip()
                    interface_up = operstate.lower() == 'up'
        except:
            pass
        
        # Method 2: Check carrier
        if not interface_up:
            try:
                carrier_path = f"/sys/class/net/{interface_name}/carrier"
                if Path(carrier_path).exists():
                    with open(carrier_path, 'r') as f:
                        carrier = f.read().strip()
                        interface_up = carrier == '1'
            except:
                pass
        
        # Method 3: Check if interface has IP address
        if not interface_up:
            ip = self._get_interface_ip(interface_name)
            interface_up = ip is not None
        
        if interface_up:
            details['status'] = 'up'
            
            # Try to get wireless connection info
            wireless_info = self._get_wireless_info(interface_name)
            details.update(wireless_info)
        else:
            details['status'] = 'down'
        
        return details
    
    def _get_wireless_info(self, interface_name: str) -> Dict:
        """Get wireless connection information using multiple methods"""
        details = {}
        
        # Method 1: Try iw command (modern systems)
        try:
            result = subprocess.run(['iw', interface_name, 'link'], capture_output=True, text=True, timeout=5)
            if result.returncode == 0 and 'Connected to' in result.stdout:
                # Parse iw link output
                for line in result.stdout.split('\n'):
                    if 'Connected to' in line:
                        # Extract SSID from next line or same line
                        if 'SSID:' in line:
                            ssid = line.split('SSID:')[1].strip()
                            details['connected_network'] = ssid
                        break
                    
                    # Try to get signal strength
                    if 'signal:' in line.lower():
                        signal_match = re.search(r'signal:\s*(-?\d+)\s*dBm', line, re.IGNORECASE)
                        if signal_match:
                            signal_dbm = int(signal_match.group(1))
                            details['signal_strength'] = self._dbm_to_percentage(signal_dbm)
        except:
            pass
        
        # Method 2: Try /proc/net/wireless (older systems)
        if not details.get('connected_network'):
            try:
                with open('/proc/net/wireless', 'r') as f:
                    for line in f:
                        if interface_name in line:
                            parts = line.split()
                            if len(parts) >= 4:
                                # Extract link quality
                                quality_str = parts[3]
                                if '.' in quality_str:
                                    quality = int(float(quality_str))
                                    details['signal_strength'] = f"{quality}%"
                                    
                                    # Convert to descriptive text
                                    if quality >= 70:
                                        details['signal_strength'] = f"Excellent ({quality}%)"
                                    elif quality >= 50:
                                        details['signal_strength'] = f"Good ({quality}%)"
                                    elif quality >= 30:
                                        details['signal_strength'] = f"Fair ({quality}%)"
                                    else:
                                        details['signal_strength'] = f"Poor ({quality}%)"
                            break
            except:
                pass
        
        # Method 3: Try iwconfig (if available)
        if not details.get('connected_network'):
            try:
                result = subprocess.run(['iwconfig', interface_name], capture_output=True, text=True, timeout=5)
                if result.returncode == 0 and 'no wireless extensions' not in result.stdout.lower():
                    # Parse iwconfig output
                    essid_match = re.search(r'ESSID:"([^"]*)"', result.stdout)
                    if essid_match and essid_match.group(1):
                        details['connected_network'] = essid_match.group(1)
                    
                    # Get signal strength
                    quality_match = re.search(r'Link Quality=(\d+)/(\d+)', result.stdout)
                    if quality_match:
                        current, total = map(int, quality_match.groups())
                        percentage = (current / total) * 100
                        details['signal_strength'] = f"{percentage:.0f}%"
                        
                        # Convert to descriptive text
                        if percentage >= 70:
                            details['signal_strength'] = f"Excellent ({percentage:.0f}%)"
                        elif percentage >= 50:
                            details['signal_strength'] = f"Good ({percentage:.0f}%)"
                        elif percentage >= 30:
                            details['signal_strength'] = f"Fair ({percentage:.0f}%)"
                        else:
                            details['signal_strength'] = f"Poor ({percentage:.0f}%)"
            except:
                pass
        
        # Method 4: Check if we can get network name from other sources
        if not details.get('connected_network'):
            # Try to get from /sys/class/net/wireless
            try:
                wireless_path = "/sys/class/net/wireless"
                if Path(wireless_path).exists():
                    # Look for interface in wireless directory
                    result = subprocess.run(['ls', wireless_path], capture_output=True, text=True)
                    if interface_name in result.stdout:
                        # Interface is wireless, but we can't get the network name
                        details['connected_network'] = 'Unknown Network'
            except:
                pass
        
        # Set default network name if still not found
        if not details.get('connected_network'):
            # If interface has IP, assume it's connected to some network
            ip = self._get_interface_ip(interface_name)
            if ip:
                details['connected_network'] = f'Network ({ip.split(".")[:3][-1]}.x)'
        
        return details
    
    def _dbm_to_percentage(self, dbm: int) -> str:
        """Convert dBm signal strength to percentage"""
        # dBm to percentage conversion (rough approximation)
        # -30 dBm = 100%, -90 dBm = 0%
        if dbm >= -30:
            percentage = 100
        elif dbm <= -90:
            percentage = 0
        else:
            percentage = int(((dbm + 90) / 60) * 100)
        
        # Convert to descriptive text
        if percentage >= 70:
            return f"Excellent ({percentage}%)"
        elif percentage >= 50:
            return f"Good ({percentage}%)"
        elif percentage >= 30:
            return f"Fair ({percentage}%)"
        else:
            return f"Poor ({percentage}%)"
    
    def _detect_connected_device(self, interface_name: str) -> Optional[str]:
        """Detect the device connected to Ethernet interface"""
        try:
            # Get ARP table
            result = subprocess.run(['arp', '-n'], capture_output=True, text=True)
            
            # Get interface IP
            ip_result = subprocess.run(['ip', 'addr', 'show', interface_name], capture_output=True, text=True)
            ip_match = re.search(r'inet (\d+\.\d+\.\d+\.\d+)', ip_result.stdout)
            
            if ip_match:
                interface_ip = ip_match.group(1)
                interface_subnet = '.'.join(interface_ip.split('.')[:3])
                
                # Find devices in same subnet
                devices = []
                for line in result.stdout.split('\n'):
                    if interface_subnet in line:
                        parts = line.split()
                        if len(parts) >= 3:
                            device_ip = parts[0]
                            mac = parts[2]
                            
                            # Skip our own interface
                            if device_ip != interface_ip:
                                # Try to identify device type
                                device_type = self._identify_device_type(mac, device_ip)
                                devices.append({'ip': device_ip, 'mac': mac, 'type': device_type})
                
                # Return the most likely router/gateway device
                for device in devices:
                    if 'router' in device['type'].lower() or 'gateway' in device['type'].lower():
                        return f"{device['type']} ({device['ip']})"
                
                # If no router identified, return first device or gateway
                if devices:
                    return f"Network Device ({devices[0]['ip']})"
            
            # Check default gateway
            try:
                gateway_result = subprocess.run(['ip', 'route', 'show', 'default'], capture_output=True, text=True)
                gateway_match = re.search(r'default via (\d+\.\d+\.\d+\.\d+)', gateway_result.stdout)
                if gateway_match:
                    gateway_ip = gateway_match.group(1)
                    return f"Gateway Router ({gateway_ip})"
            except:
                pass
                
        except Exception as e:
            logger.error(f"Error detecting connected device: {e}")
        
        return "Unknown Device"
    
    def _identify_device_type(self, mac: str, ip: str) -> str:
        """Identify device type based on MAC address OUI and IP patterns"""
        # Common router IP patterns
        if ip.endswith(('.1', '.254', '.254.1')):
            return "Router/Gateway"
        
        # MAC address patterns for common manufacturers
        mac_prefix = mac[:8].upper()
        
        router_macs = {
            '00:04:5A': 'D-Link',
            '00:0C:E1': '3Com',
            '00:0D:B9': 'Intel',
            '00:10:18': 'Broadcom',
            '00:11:22': 'Netgear',
            '00:13:10': 'Linksys',
            '00:13:46': 'Apple',
            '00:15:6D': 'Cisco',
            '00:16:01': 'Belkin',
            '00:17:3F': 'Netgear',
            '00:18:F3': 'Netgear',
            '00:19:15': 'D-Link',
            '00:1B:9F': 'Cisco',
            '00:1D:7F': 'Cisco',
            '00:1E:58': 'Cisco',
            '00:22:6B': 'Cisco',
            '00:23:AE': 'Cisco',
            '00:24:B1': 'Cisco',
            '00:26:8A': 'Cisco',
            '00:27:0E': 'Cisco',
            '00:50:56': 'VMware',
            '08:00:27': 'Oracle VirtualBox',
            '52:54:00': 'KVM/QEMU',
        }
        
        if mac_prefix in router_macs:
            return f"{router_macs[mac_prefix]} Router"
        
        # Server/workstation patterns
        if ip.endswith(('.100', '.101', '.102', '.103')):
            return "Server"
        
        # Default to generic network device
        return "Network Device"
    
    def scan_network(self, interface_name: str, target_range: str = None) -> List[Dict]:
        """Perform real network scanning on the specified interface"""
        if not target_range:
            # Auto-detect network range based on interface IP
            interface_ip = self._get_interface_ip(interface_name)
            if interface_ip:
                target_range = '.'.join(interface_ip.split('.')[:3]) + '.0/24'
            else:
                return []
        
        scan_results = []
        
        # Use nmap if available, otherwise use ping sweep
        if self._command_exists('nmap'):
            scan_results = self._nmap_scan(target_range)
        else:
            scan_results = self._ping_sweep(target_range)
        
        return scan_results
    
    def _get_interface_ip(self, interface_name: str) -> Optional[str]:
        """Get IP address of interface"""
        try:
            result = subprocess.run(['ip', 'addr', 'show', interface_name], capture_output=True, text=True)
            ip_match = re.search(r'inet (\d+\.\d+\.\d+\.\d+)', result.stdout)
            if ip_match:
                return ip_match.group(1)
        except:
            pass
        return None
    
    def _command_exists(self, command: str) -> bool:
        """Check if command exists in system"""
        try:
            subprocess.run(['which', command], capture_output=True, check=True)
            return True
        except:
            return False
    
    def _nmap_scan(self, target_range: str) -> List[Dict]:
        """Use nmap for network scanning"""
        results = []
        
        try:
            # Perform fast scan
            cmd = ['nmap', '-sn', target_range]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            # Parse nmap output
            lines = result.stdout.split('\n')
            current_host = {}
            
            for line in lines:
                if 'Nmap scan report for' in line:
                    if current_host:
                        results.append(current_host)
                    
                    # Extract IP and hostname
                    if '(' in line:
                        hostname = line.split('for ')[1].split(' (')[0]
                        ip = line.split('(')[1].split(')')[0]
                    else:
                        hostname = line.split('for ')[1]
                        ip = hostname
                    
                    current_host = {
                        'ip': ip,
                        'hostname': hostname,
                        'status': 'active',
                        'mac': None,
                        'vendor': None,
                        'open_ports': []
                    }
                
                elif 'MAC Address:' in line and current_host:
                    mac_line = line.split('MAC Address: ')[1]
                    mac = mac_line.split()[0]
                    vendor = ' '.join(mac_line.split('(')[1].split(')')[0].split()) if '(' in mac_line else 'Unknown'
                    
                    current_host['mac'] = mac
                    current_host['vendor'] = vendor
            
            # Add last host
            if current_host:
                results.append(current_host)
                
        except subprocess.TimeoutExpired:
            logger.error("Nmap scan timed out")
        except Exception as e:
            logger.error(f"Nmap scan failed: {e}")
        
        return results
    
    def _ping_sweep(self, target_range: str) -> List[Dict]:
        """Perform ping sweep for network discovery"""
        results = []
        
        try:
            # Extract network range
            if '/' in target_range:
                network = target_range.split('/')[0]
                base_ip = '.'.join(network.split('.')[:3])
            else:
                base_ip = '.'.join(target_range.split('.')[:3])
            
            # Ping sweep common addresses
            common_ips = [f"{base_ip}.{i}" for i in range(1, 255)]
            
            for ip in common_ips[:20]:  # Limit to first 20 for demo
                try:
                    result = subprocess.run(['ping', '-c', '1', '-W', '1', ip], 
                                          capture_output=True, text=True, timeout=2)
                    
                    if result.returncode == 0:
                        # Host is up, try to get MAC
                        mac = self._get_mac_for_ip(ip)
                        
                        results.append({
                            'ip': ip,
                            'hostname': ip,  # Could resolve hostname
                            'status': 'active',
                            'mac': mac,
                            'vendor': self._identify_device_type(mac, ip) if mac else 'Unknown',
                            'open_ports': []
                        })
                        
                except:
                    continue
                    
        except Exception as e:
            logger.error(f"Ping sweep failed: {e}")
        
        return results
    
    def _get_mac_for_ip(self, ip: str) -> Optional[str]:
        """Get MAC address for IP using ARP table"""
        try:
            result = subprocess.run(['arp', '-n', ip], capture_output=True, text=True)
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines:
                    if ip in line:
                        parts = line.split()
                        if len(parts) >= 3:
                            return parts[2]
        except:
            pass
        return None

# Global detector instance
detector = RealNetworkDetector()

def get_network_detector() -> RealNetworkDetector:
    """Get the global network detector instance"""
    return detector
