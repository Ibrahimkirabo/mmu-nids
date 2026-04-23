#!/usr/bin/env python3
"""
Network Connection Manager
Handles network interface connection and management for NIDS
"""

import subprocess
import logging
import time
import re
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from enum import Enum

logger = logging.getLogger(__name__)

class InterfaceType(Enum):
    ETHERNET = "ethernet"
    WIRELESS = "wireless"
    LOOPBACK = "loopback"
    VIRTUAL = "virtual"

class ConnectionStatus(Enum):
    DISCONNECTED = "disconnected"
    CONNECTING = "connecting"
    CONNECTED = "connected"
    FAILED = "failed"

@dataclass
class NetworkInterface:
    name: str
    type: InterfaceType
    status: ConnectionStatus
    ip_address: Optional[str]
    mac_address: str
    gateway: Optional[str]
    dns_servers: List[str]
    speed: str
    is_default_route: bool
    wireless_info: Optional[Dict] = None

@dataclass
class WirelessNetwork:
    ssid: str
    bssid: str
    frequency: int
    signal_strength: int
    security: str
    channel: int
    quality: int

class NetworkConnectionManager:
    """Manages network interface connections and configurations"""
    
    def __init__(self):
        self.interfaces: Dict[str, NetworkInterface] = {}
        self.wireless_networks: Dict[str, List[WirelessNetwork]] = {}
        self.refresh_interfaces()
        
    def refresh_interfaces(self) -> None:
        """Refresh all network interfaces and their status"""
        self.interfaces.clear()
        
        try:
            # Get interface information using ip command
            result = subprocess.run(['ip', 'link', 'show'], 
                                  capture_output=True, text=True, timeout=10)
            
            interfaces = self._parse_ip_link_show(result.stdout)
            
            # Get IP addresses for each interface
            result = subprocess.run(['ip', 'addr', 'show'], 
                                  capture_output=True, text=True, timeout=10)
            self._update_interface_addresses(result.stdout, interfaces)
            
            # Get routing information
            result = subprocess.run(['ip', 'route', 'show'], 
                                  capture_output=True, text=True, timeout=10)
            self._update_routing_info(result.stdout, interfaces)
            
            self.interfaces = interfaces
            
        except Exception as e:
            logger.error(f"Error refreshing interfaces: {e}")
    
    def _parse_ip_link_show(self, output: str) -> Dict[str, NetworkInterface]:
        """Parse ip link show output to get interface information"""
        interfaces = {}
        current_iface = None
        
        for line in output.split('\n'):
            line = line.strip()
            
            # Interface line
            if re.match(r'^\d+:', line):
                parts = line.split()
                if len(parts) >= 2:
                    iface_name = parts[1].rstrip(':')
                    
                    # Skip loopback
                    if iface_name == 'lo':
                        continue
                    
                    # Determine interface type
                    iface_type = self._determine_interface_type(iface_name)
                    
                    # Check if interface is up
                    status = ConnectionStatus.CONNECTED if 'UP' in line.upper() else ConnectionStatus.DISCONNECTED
                    
                    # Get MAC address
                    mac_address = "Unknown"
                    for part in parts:
                        if re.match(r'^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$', part):
                            mac_address = part
                            break
                    
                    current_iface = NetworkInterface(
                        name=iface_name,
                        type=iface_type,
                        status=status,
                        ip_address=None,
                        mac_address=mac_address,
                        gateway=None,
                        dns_servers=[],
                        speed="Unknown",
                        is_default_route=False
                    )
                    
                    interfaces[iface_name] = current_iface
        
        return interfaces
    
    def _determine_interface_type(self, name: str) -> InterfaceType:
        """Determine interface type based on name"""
        name_lower = name.lower()
        
        if name_lower.startswith('eth') or name_lower.startswith('en'):
            return InterfaceType.ETHERNET
        elif name_lower.startswith('wl') or name_lower.startswith('wlan'):
            return InterfaceType.WIRELESS
        elif name_lower.startswith('lo'):
            return InterfaceType.LOOPBACK
        else:
            return InterfaceType.VIRTUAL
    
    def _update_interface_addresses(self, output: str, interfaces: Dict[str, NetworkInterface]) -> None:
        """Update interface IP addresses from ip addr show output"""
        current_iface = None
        
        for line in output.split('\n'):
            line = line.strip()
            
            # Interface line
            if re.match(r'^\d+:', line):
                parts = line.split()
                if len(parts) >= 2:
                    iface_name = parts[1].rstrip(':')
                    current_iface = interfaces.get(iface_name)
            
            # IP address line
            elif current_iface and 'inet ' in line:
                parts = line.split()
                for part in parts:
                    if part.startswith('inet'):
                        ip_addr = part.split()[1].split('/')[0]
                        if not ip_addr.startswith('127.'):
                            current_iface.ip_address = ip_addr
                        break
    
    def _update_routing_info(self, output: str, interfaces: Dict[str, NetworkInterface]) -> None:
        """Update routing information"""
        for line in output.split('\n'):
            line = line.strip()
            
            # Default route
            if line.startswith('default via'):
                parts = line.split()
                if len(parts) >= 3:
                    gateway = parts[2]
                    
                    # Find which interface this route uses
                    if 'dev' in line:
                        dev_index = line.index('dev')
                        iface_parts = line[dev_index:].split()
                        if len(iface_parts) >= 2:
                            iface_name = iface_parts[1]
                            if iface_name in interfaces:
                                interfaces[iface_name].gateway = gateway
                                interfaces[iface_name].is_default_route = True
    
    def get_available_interfaces(self) -> List[NetworkInterface]:
        """Get all available network interfaces"""
        return list(self.interfaces.values())
    
    def get_ethernet_interfaces(self) -> List[NetworkInterface]:
        """Get all Ethernet interfaces"""
        return [iface for iface in self.interfaces.values() 
                if iface.type == InterfaceType.ETHERNET]
    
    def get_wireless_interfaces(self) -> List[NetworkInterface]:
        """Get all wireless interfaces"""
        return [iface for iface in self.interfaces.values() 
                if iface.type == InterfaceType.WIRELESS]
    
    def scan_wireless_networks(self, interface_name: str) -> List[WirelessNetwork]:
        """Scan for available wireless networks on an interface"""
        if interface_name not in self.interfaces:
            raise ValueError(f"Interface {interface_name} not found")
        
        iface = self.interfaces[interface_name]
        if iface.type != InterfaceType.WIRELESS:
            raise ValueError(f"Interface {interface_name} is not wireless")
        
        try:
            # Use iwlist to scan for networks
            result = subprocess.run(['iwlist', interface_name, 'scan'], 
                                  capture_output=True, text=True, timeout=30)
            
            if result.returncode != 0:
                logger.error(f"Wireless scan failed: {result.stderr}")
                return []
            
            networks = self._parse_wireless_scan(result.stdout)
            self.wireless_networks[interface_name] = networks
            
            return networks
            
        except subprocess.TimeoutExpired:
            logger.error("Wireless scan timed out")
            return []
        except Exception as e:
            logger.error(f"Error scanning wireless networks: {e}")
            return []
    
    def _parse_wireless_scan(self, output: str) -> List[WirelessNetwork]:
        """Parse iwlist scan output"""
        networks = []
        current_network = {}
        
        for line in output.split('\n'):
            line = line.strip()
            
            # New cell
            if line.startswith('Cell'):
                if current_network:
                    networks.append(self._create_wireless_network(current_network))
                current_network = {}
                
                # Extract BSSID
                match = re.search(r'Cell \d+ - Address: ([0-9A-Fa-f:]{17})', line)
                if match:
                    current_network['bssid'] = match.group(1)
            
            # ESSID/SSID
            elif 'ESSID:' in line:
                match = re.search(r'ESSID:"([^"]*)"', line)
                if match:
                    current_network['ssid'] = match.group(1)
            
            # Frequency/Channel
            elif 'Frequency:' in line:
                match = re.search(r'Frequency:(\d+\.\d+) GHz \(Channel (\d+)\)', line)
                if match:
                    current_network['frequency'] = int(float(match.group(1)) * 1000)
                    current_network['channel'] = int(match.group(2))
            
            # Quality/Signal
            elif 'Quality=' in line:
                match = re.search(r'Quality=(\d+)/(\d+).*Signal level=(.+) dBm', line)
                if match:
                    quality = int(match.group(1))
                    max_quality = int(match.group(2))
                    signal_str = match.group(3)
                    
                    current_network['quality'] = int((quality / max_quality) * 100)
                    current_network['signal_strength'] = int(signal_str)
            
            # Security
            elif 'Encryption key:' in line:
                if 'on' in line:
                    current_network['security'] = 'WEP/WPA/WPA2'
                else:
                    current_network['security'] = 'Open'
        
        # Add last network
        if current_network:
            networks.append(self._create_wireless_network(current_network))
        
        return networks
    
    def _create_wireless_network(self, network_data: Dict) -> WirelessNetwork:
        """Create WirelessNetwork object from parsed data"""
        return WirelessNetwork(
            ssid=network_data.get('ssid', 'Unknown'),
            bssid=network_data.get('bssid', 'Unknown'),
            frequency=network_data.get('frequency', 0),
            signal_strength=network_data.get('signal_strength', 0),
            security=network_data.get('security', 'Unknown'),
            channel=network_data.get('channel', 0),
            quality=network_data.get('quality', 0)
        )
    
    def connect_ethernet(self, interface_name: str) -> bool:
        """Connect to Ethernet interface"""
        if interface_name not in self.interfaces:
            raise ValueError(f"Interface {interface_name} not found")
        
        iface = self.interfaces[interface_name]
        if iface.type != InterfaceType.ETHERNET:
            raise ValueError(f"Interface {interface_name} is not Ethernet")
        
        try:
            # Bring interface up
            subprocess.run(['ip', 'link', 'set', interface_name, 'up'], 
                          check=True, timeout=10)
            
            # Request DHCP
            subprocess.run(['dhclient', interface_name], 
                          check=True, timeout=30)
            
            # Wait a moment for connection
            time.sleep(3)
            
            # Refresh interface status
            self.refresh_interfaces()
            
            # Check if we got an IP
            updated_iface = self.interfaces.get(interface_name)
            if updated_iface and updated_iface.ip_address:
                logger.info(f"Successfully connected to {interface_name}")
                return True
            else:
                logger.error(f"Failed to get IP address on {interface_name}")
                return False
                
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to connect to {interface_name}: {e}")
            return False
        except Exception as e:
            logger.error(f"Error connecting to {interface_name}: {e}")
            return False
    
    def connect_wireless(self, interface_name: str, ssid: str, password: str = "") -> bool:
        """Connect to wireless network"""
        if interface_name not in self.interfaces:
            raise ValueError(f"Interface {interface_name} not found")
        
        iface = self.interfaces[interface_name]
        if iface.type != InterfaceType.WIRELESS:
            raise ValueError(f"Interface {interface_name} is not wireless")
        
        try:
            # Kill any existing wpa_supplicant processes
            subprocess.run(['pkill', '-f', f'wpa_supplicant.*{interface_name}'], 
                          capture_output=True, timeout=5)
            
            # Generate wpa_supplicant configuration
            config = self._generate_wpa_config(ssid, password)
            
            # Write config to temporary file
            config_file = f'/tmp/wpa_{interface_name}.conf'
            with open(config_file, 'w') as f:
                f.write(config)
            
            # Start wpa_supplicant
            subprocess.run(['wpa_supplicant', '-B', '-i', interface_name, 
                          '-c', config_file], check=True, timeout=10)
            
            # Wait for association
            time.sleep(5)
            
            # Request DHCP
            subprocess.run(['dhclient', interface_name], 
                          check=True, timeout=30)
            
            # Wait for connection
            time.sleep(3)
            
            # Refresh interface status
            self.refresh_interfaces()
            
            # Check if we got an IP
            updated_iface = self.interfaces.get(interface_name)
            if updated_iface and updated_iface.ip_address:
                logger.info(f"Successfully connected to {ssid} on {interface_name}")
                return True
            else:
                logger.error(f"Failed to get IP address on {interface_name}")
                return False
                
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to connect to wireless network: {e}")
            return False
        except Exception as e:
            logger.error(f"Error connecting to wireless network: {e}")
            return False
        finally:
            # Clean up config file
            try:
                import os
                os.unlink(config_file)
            except:
                pass
    
    def _generate_wpa_config(self, ssid: str, password: str) -> str:
        """Generate wpa_supplicant configuration"""
        if password:
            # WPA/WPA2 network
            return f"""network={{
    ssid="{ssid}"
    psk="{password}"
    key_mgmt=WPA-PSK
}}"""
        else:
            # Open network
            return f"""network={{
    ssid="{ssid}"
    key_mgmt=NONE
}}"""
    
    def disconnect_interface(self, interface_name: str) -> bool:
        """Disconnect from network interface"""
        if interface_name not in self.interfaces:
            raise ValueError(f"Interface {interface_name} not found")
        
        try:
            # Release DHCP lease
            subprocess.run(['dhclient', '-r', interface_name], 
                          capture_output=True, timeout=10)
            
            # Bring interface down
            subprocess.run(['ip', 'link', 'set', interface_name, 'down'], 
                          check=True, timeout=10)
            
            # Kill wpa_supplicant if wireless
            iface = self.interfaces[interface_name]
            if iface.type == InterfaceType.WIRELESS:
                subprocess.run(['pkill', '-f', f'wpa_supplicant.*{interface_name}'], 
                              capture_output=True, timeout=5)
            
            # Refresh status
            self.refresh_interfaces()
            
            logger.info(f"Disconnected from {interface_name}")
            return True
            
        except Exception as e:
            logger.error(f"Error disconnecting from {interface_name}: {e}")
            return False
    
    def get_interface_status(self, interface_name: str) -> Optional[NetworkInterface]:
        """Get current status of a specific interface"""
        self.refresh_interfaces()
        return self.interfaces.get(interface_name)
    
    def check_ethernet_cable(self, interface_name: str) -> bool:
        """Check if Ethernet cable is connected"""
        if interface_name not in self.interfaces:
            return False
        
        iface = self.interfaces[interface_name]
        if iface.type != InterfaceType.ETHERNET:
            return False
        
        try:
            # Check carrier status
            result = subprocess.run(['cat', f'/sys/class/net/{interface_name}/carrier'], 
                                  capture_output=True, text=True, timeout=5)
            
            if result.returncode == 0 and result.stdout.strip() == '1':
                return True
            else:
                return False
                
        except Exception:
            # Fallback: check if interface is up and has link
            return iface.status == ConnectionStatus.CONNECTED

# Global instance
network_connection_manager = NetworkConnectionManager()

def get_network_connection_manager() -> NetworkConnectionManager:
    """Get the global network connection manager instance"""
    return network_connection_manager
