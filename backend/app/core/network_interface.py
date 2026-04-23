#!/usr/bin/env python3
"""
Network Interface Manager
Handles network interface selection and monitoring for NIDS
"""

import psutil
import socket
import subprocess
import logging
from typing import List, Dict, Optional
from dataclasses import dataclass

logger = logging.getLogger(__name__)

@dataclass
class NetworkInterface:
    name: str
    type: str  # 'ethernet' or 'wireless'
    ip_address: str
    netmask: str
    gateway: str
    is_active: bool
    speed: str
    mac_address: str

def _ip_link_show_flags(interface_name: str) -> str:
    """Return raw `ip link show` output for interface, or empty string."""
    try:
        result = subprocess.run(
            ["ip", "link", "show", "dev", interface_name],
            capture_output=True,
            text=True,
            timeout=8,
        )
        if result.returncode != 0:
            return ""
        return result.stdout or ""
    except Exception as e:
        logger.debug("ip link show failed for %s: %s", interface_name, e)
        return ""


def is_interface_promiscuous(interface_name: str) -> bool:
    """True if kernel reports PROMISC on this interface (SPAN/mirror visibility)."""
    return "PROMISC" in _ip_link_show_flags(interface_name)


def _ip_bin() -> str:
    import shutil
    return shutil.which("ip") or "/sbin/ip"


def _run_ip_link_promisc(interface_name: str, enabled: bool, *, use_sudo: bool = False) -> tuple[bool, str]:
    """Run `ip link set dev <iface> promisc on|off`, optionally with `sudo -n`."""
    cmd = ["ip", "link", "set", "dev", interface_name, "promisc", "on" if enabled else "off"]
    if use_sudo:
        cmd = ["sudo", "-n"] + cmd
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=12)
        if result.returncode != 0:
            err = (result.stderr or result.stdout or "ip link failed").strip()
            return False, err
        return True, ""
    except FileNotFoundError:
        return False, "ip command not found (install iproute2)"
    except Exception as e:
        return False, str(e)


def set_interface_promiscuous(interface_name: str, enabled: bool) -> tuple[bool, str]:
    """
    Enable or disable promiscuous mode.
    Tries direct `ip link` first; if that fails with a permissions error,
    falls back to `sudo -n ip link` (works once the sudoers drop-in is installed).
    Returns (success, error_message).
    """
    ok, err = _run_ip_link_promisc(interface_name, enabled, use_sudo=False)
    if ok:
        return True, ""
    # If direct call fails with a permissions-related message, try sudo -n
    if any(kw in err.lower() for kw in ("not permitted", "permission", "rtnetlink", "operation")):
        ok2, err2 = _run_ip_link_promisc(interface_name, enabled, use_sudo=True)
        if ok2:
            return True, ""
        # Return the sudo error (more helpful than the original)
        return False, err2
    return False, err


def promisc_sudoers_setup_command() -> str:
    """One-time terminal command to allow password-free `ip link` for promiscuous mode."""
    import os, pwd, shutil
    try:
        user = pwd.getpwuid(os.getuid()).pw_name
    except Exception:
        user = os.environ.get("USER") or "$(whoami)"
    ip = shutil.which("ip") or "/sbin/ip"
    drop_in = "/etc/sudoers.d/nids_promisc"
    line = f"{user} ALL=(root) NOPASSWD: {ip}"
    return (
        f'echo "{line}" | sudo tee {drop_in} '
        f"&& sudo chmod 0440 {drop_in} "
        f"&& sudo visudo -c -f {drop_in}"
    )


class NetworkInterfaceManager:
    """Manages network interfaces for NIDS monitoring"""
    
    def __init__(self):
        self.interfaces = self._discover_interfaces()
        self.monitoring_interface = None
        # When live capture enables promisc, we remember to restore on stop.
        self._promisc_iface_nids: Optional[str] = None
        self._promisc_turned_on_by_nids: bool = False
        self._promisc_last_error: Optional[str] = None
        
    def _discover_interfaces(self) -> List[NetworkInterface]:
        """Discover all available network interfaces"""
        interfaces = []
        
        # Get network interfaces using psutil
        net_if_addrs = psutil.net_if_addrs()
        net_if_stats = psutil.net_if_stats()
        
        for interface_name, addresses in net_if_addrs.items():
            try:
                stats = net_if_stats.get(interface_name)
                if not stats or not stats.isup:
                    continue
                    
                # Extract interface information
                interface_info = self._extract_interface_info(
                    interface_name, addresses, stats
                )
                
                if interface_info:
                    interfaces.append(interface_info)
                    
            except Exception as e:
                logger.warning(f"Error processing interface {interface_name}: {e}")
                continue
                
        return interfaces
    
    def _extract_interface_info(self, name: str, addresses: list, stats) -> Optional[NetworkInterface]:
        """Extract detailed information for a network interface"""
        try:
            ip_address = None
            netmask = None
            mac_address = None
            
            for addr in addresses:
                if addr.family == socket.AF_INET and ip_address is None:
                    ip_address = addr.address
                    netmask = addr.netmask
                elif addr.family == psutil.AF_LINK:
                    mac_address = addr.address
            
            if not ip_address:
                return None
            
            # Determine interface type
            interface_type = 'wireless' if 'wl' in name.lower() or 'wlan' in name.lower() else 'ethernet'
            
            # Get gateway
            gateway = self._get_gateway(name)
            
            # Get speed
            speed = f"{stats.speed} Mbps" if stats.speed > 0 else "Unknown"
            
            return NetworkInterface(
                name=name,
                type=interface_type,
                ip_address=ip_address,
                netmask=netmask or "255.255.255.0",
                gateway=gateway,
                is_active=stats.isup,
                speed=speed,
                mac_address=mac_address or "Unknown"
            )
            
        except Exception as e:
            logger.warning(f"Error extracting info for {name}: {e}")
            return None
    
    def _get_gateway(self, interface_name: str) -> str:
        """Get gateway for specific interface"""
        try:
            result = subprocess.run(
                ['ip', 'route', 'show', 'dev', interface_name],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            for line in result.stdout.split('\n'):
                if 'default via' in line:
                    parts = line.split()
                    for i, part in enumerate(parts):
                        if part == 'via' and i + 1 < len(parts):
                            return parts[i + 1]
            
            return "Unknown"
            
        except Exception:
            return "Unknown"
    
    def get_active_interfaces(self) -> List[NetworkInterface]:
        """Get list of active network interfaces"""
        return [iface for iface in self.interfaces if iface.is_active]
    
    def get_interface_by_name(self, name: str) -> Optional[NetworkInterface]:
        """Get interface by name"""
        for iface in self.interfaces:
            if iface.name == name:
                return iface
        return None
    
    def set_monitoring_interface(self, interface_name: str) -> bool:
        """Set the interface for NIDS monitoring"""
        interface = self.get_interface_by_name(interface_name)
        
        if not interface:
            logger.error(f"Interface {interface_name} not found")
            return False
        
        if not interface.is_active:
            logger.error(f"Interface {interface_name} is not active")
            return False
        
        self.monitoring_interface = interface
        logger.info(f"Set monitoring interface to {interface_name} ({interface.ip_address})")
        return True
    
    def get_monitoring_interface(self) -> Optional[NetworkInterface]:
        """Get currently selected monitoring interface"""
        return self.monitoring_interface
    
    def start_packet_capture(self, interface_name: str) -> bool:
        """Start packet capture on specified interface"""
        interface = self.get_interface_by_name(interface_name)
        
        if not interface:
            logger.error(f"Cannot start capture on {interface_name}: interface not found")
            return False
        
        try:
            # Check if we have permission to capture packets
            if interface.type == 'wireless':
                # For wireless, we might need to set monitor mode
                logger.info(f"Starting wireless capture on {interface_name}")
            else:
                logger.info(f"Starting Ethernet capture on {interface_name}")
            
            # This would integrate with scapy for actual packet capture
            logger.info(f"Packet capture started on {interface_name}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to start packet capture: {e}")
            return False
    
    def get_interface_stats(self, interface_name: str) -> Dict:
        """Get detailed statistics for an interface"""
        interface = self.get_interface_by_name(interface_name)
        
        if not interface:
            return {}
        
        try:
            stats = psutil.net_io_counters(pernic=True).get(interface_name, {})
            
            return {
                'name': interface.name,
                'type': interface.type,
                'ip_address': interface.ip_address,
                'mac_address': interface.mac_address,
                'gateway': interface.gateway,
                'speed': interface.speed,
                'bytes_sent': stats.bytes_sent,
                'bytes_recv': stats.bytes_recv,
                'packets_sent': stats.packets_sent,
                'packets_recv': stats.packets_recv,
                'errors_in': stats.errin,
                'errors_out': stats.errout,
                'drops_in': stats.dropin,
                'drops_out': stats.dropout
            }
            
        except Exception as e:
            logger.error(f"Error getting stats for {interface_name}: {e}")
            return {}
    
    def refresh_interfaces(self) -> None:
        """Refresh the list of network interfaces"""
        self.interfaces = self._discover_interfaces()
        logger.info(f"Refreshed interfaces: found {len(self.interfaces)} interfaces")

    def get_promiscuous_status(self, interface_name: Optional[str] = None) -> Dict:
        """Return promiscuous mode state for an interface (or monitoring interface)."""
        name = interface_name
        if name is None and self.monitoring_interface:
            name = self.monitoring_interface.name
        if not name:
            return {
                "interface": None,
                "promiscuous_active": False,
                "managed_by_nids": False,
                "last_error": None,
            }
        active = is_interface_promiscuous(name)
        return {
            "interface": name,
            "promiscuous_active": active,
            "managed_by_nids": self._promisc_turned_on_by_nids
            and self._promisc_iface_nids == name,
            "last_error": self._promisc_last_error,
        }

    def apply_promisc_for_capture(
        self, interface_name: str, *, enable: bool
    ) -> tuple[bool, str]:
        """
        Enable promiscuous mode when starting live IDS capture.
        If the interface was already promiscuous, we do not turn it off on stop.
        """
        if not enable:
            return True, ""
        was_on = is_interface_promiscuous(interface_name)
        ok, err = set_interface_promiscuous(interface_name, True)
        if ok:
            self._promisc_last_error = None
            self._promisc_iface_nids = interface_name
            # Only restore promisc off on stop if we transitioned off→on here.
            self._promisc_turned_on_by_nids = not was_on
            if not was_on:
                logger.info("Promiscuous mode enabled on %s for capture", interface_name)
            else:
                logger.info("Promiscuous mode already active on %s (will not disable on stop)", interface_name)
        else:
            self._promisc_last_error = err
        return ok, err

    def restore_promisc_after_capture(self, interface_name: str) -> tuple[bool, str]:
        """
        Turn promiscuous mode off only if this session enabled it (was off before).
        """
        if not self._promisc_turned_on_by_nids:
            self._promisc_iface_nids = None
            return True, ""
        if self._promisc_iface_nids != interface_name:
            return True, ""
        ok, err = set_interface_promiscuous(interface_name, False)
        if ok:
            self._promisc_last_error = None
            logger.info("Promiscuous mode restored (off) on %s after capture stop", interface_name)
            self._promisc_iface_nids = None
            self._promisc_turned_on_by_nids = False
        else:
            self._promisc_last_error = err
            logger.warning("Could not disable promisc on %s: %s", interface_name, err)
        return ok, err

    def clear_promisc_tracking(self) -> None:
        """Forget NIDS-managed promisc state (e.g. after failed stop)."""
        self._promisc_iface_nids = None
        self._promisc_turned_on_by_nids = False
        self._promisc_last_error = None

# Global instance
network_manager = NetworkInterfaceManager()

def get_network_manager() -> NetworkInterfaceManager:
    """Get the global network manager instance"""
    return network_manager
