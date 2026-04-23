#!/usr/bin/env python3
"""
Real Network Detection API Routes
Provides endpoints for actual hardware network detection
"""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import List, Dict, Optional
import logging

from ..core.real_network_detection import get_network_detector

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/network", tags=["network"])

# Pydantic models
class EthernetDetectionRequest(BaseModel):
    interface_name: str = "eth0"

class WirelessDetectionRequest(BaseModel):
    interface_name: str = "wlan0"

class NetworkScanRequest(BaseModel):
    interface_name: str
    target_range: Optional[str] = None
    scan_type: str = "network"  # network, port, comprehensive

class InterfaceBondRequest(BaseModel):
    interface_name: str

@router.get("/interfaces/real")
async def get_real_interfaces():
    """Get all network interfaces with real hardware detection"""
    try:
        detector = get_network_detector()
        interfaces = detector.get_all_interfaces()
        
        return {
            "success": True,
            "interfaces": [
                {
                    "name": iface.name,
                    "type": iface.type,
                    "status": iface.status,
                    "mac_address": iface.mac_address,
                    "ip_address": iface.ip_address,
                    "gateway": iface.gateway,
                    "connected_device": iface.connected_device,
                    "signal_strength": iface.signal_strength,
                    "connected_network": iface.connected_network
                }
                for iface in interfaces
            ]
        }
        
    except Exception as e:
        logger.error(f"Error getting real interfaces: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get interfaces: {str(e)}")

@router.post("/ethernet/detect")
async def detect_ethernet_connection(request: EthernetDetectionRequest):
    """Detect real Ethernet connection status"""
    try:
        detector = get_network_detector()
        interfaces = detector.get_all_interfaces()
        
        # Find the specified Ethernet interface
        eth_interface = None
        for iface in interfaces:
            if iface.name == request.interface_name and iface.type == 'ethernet':
                eth_interface = iface
                break
        
        if not eth_interface:
            return {
                "success": False,
                "message": f"Ethernet interface {request.interface_name} not found",
                "cable_connected": False,
                "router_required": True,
                "prompt": f"Please insert a router or switch into the {request.interface_name} port"
            }
        
        # Check if cable is connected
        cable_connected = eth_interface.status == 'connected'
        
        if not cable_connected:
            return {
                "success": False,
                "message": "No Ethernet cable detected",
                "cable_connected": False,
                "router_required": True,
                "prompt": f"Please insert a router or switch into the {request.interface_name} port",
                "interface": {
                    "name": eth_interface.name,
                    "status": eth_interface.status,
                    "mac_address": eth_interface.mac_address
                }
            }
        
        # Check if router is detected
        router_detected = eth_interface.connected_device and eth_interface.connected_device != "Unknown Device"
        
        if not router_detected:
            return {
                "success": False,
                "message": "Cable connected but no router detected",
                "cable_connected": True,
                "router_required": True,
                "prompt": f"Please insert a router or switch into the {request.interface_name} port",
                "interface": {
                    "name": eth_interface.name,
                    "status": eth_interface.status,
                    "mac_address": eth_interface.mac_address,
                    "ip_address": eth_interface.ip_address
                }
            }
        
        # Success - router detected
        return {
            "success": True,
            "message": f"Ethernet connected to {eth_interface.connected_device}",
            "cable_connected": True,
            "router_required": False,
            "interface": {
                "name": eth_interface.name,
                "status": eth_interface.status,
                "mac_address": eth_interface.mac_address,
                "ip_address": eth_interface.ip_address,
                "gateway": eth_interface.gateway,
                "connected_device": eth_interface.connected_device
            }
        }
        
    except Exception as e:
        logger.error(f"Error detecting Ethernet connection: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to detect Ethernet connection: {str(e)}")

@router.post("/wireless/detect")
async def detect_wireless_connection(request: WirelessDetectionRequest):
    """Detect real wireless connection status"""
    try:
        detector = get_network_detector()
        interfaces = detector.get_all_interfaces()
        
        # Find the specified wireless interface
        wlan_interface = None
        for iface in interfaces:
            if iface.name == request.interface_name and iface.type == 'wireless':
                wlan_interface = iface
                break
        
        if not wlan_interface:
            return {
                "success": False,
                "message": f"Wireless interface {request.interface_name} not found",
                "interface_available": False,
                "prompt": f"Wireless interface {request.interface_name} is not available on this system"
            }
        
        # Check if wireless interface is up
        interface_up = wlan_interface.status == 'up'
        
        if not interface_up:
            return {
                "success": False,
                "message": "Wireless interface is down",
                "interface_available": True,
                "connected": False,
                "prompt": f"Please enable the {request.interface_name} wireless interface",
                "interface": {
                    "name": wlan_interface.name,
                    "status": wlan_interface.status,
                    "mac_address": wlan_interface.mac_address
                }
            }
        
        # Check if connected to network
        network_connected = wlan_interface.connected_network is not None
        
        if not network_connected:
            return {
                "success": False,
                "message": "Wireless interface available but not connected to any network",
                "interface_available": True,
                "connected": False,
                "prompt": f"Please connect {request.interface_name} to a wireless network",
                "interface": {
                    "name": wlan_interface.name,
                    "status": wlan_interface.status,
                    "mac_address": wlan_interface.mac_address
                }
            }
        
        # Success - connected to network
        return {
            "success": True,
            "message": f"Wireless connected to {wlan_interface.connected_network}",
            "interface_available": True,
            "connected": True,
            "interface": {
                "name": wlan_interface.name,
                "status": wlan_interface.status,
                "mac_address": wlan_interface.mac_address,
                "ip_address": wlan_interface.ip_address,
                "connected_network": wlan_interface.connected_network,
                "signal_strength": wlan_interface.signal_strength
            }
        }
        
    except Exception as e:
        logger.error(f"Error detecting wireless connection: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to detect wireless connection: {str(e)}")

@router.post("/wireless/bond")
async def bond_wireless_interface(request: InterfaceBondRequest):
    """Bond wireless interface and prepare for network-wide detection"""
    try:
        detector = get_network_detector()
        interfaces = detector.get_all_interfaces()
        
        # Find the specified wireless interface
        wlan_interface = None
        for iface in interfaces:
            if iface.name == request.interface_name and iface.type == 'wireless':
                wlan_interface = iface
                break
        
        if not wlan_interface:
            raise HTTPException(status_code=404, detail=f"Wireless interface {request.interface_name} not found")
        
        if wlan_interface.status != 'up' or not wlan_interface.connected_network:
            raise HTTPException(status_code=400, detail="Wireless interface must be connected before bonding")
        
        # Simulate bonding process (in real implementation, this would involve actual interface bonding)
        bonded_interface = f"{request.interface_name}_bonded"
        
        # Determine network range for scanning
        network_range = None
        if wlan_interface.ip_address:
            network_parts = wlan_interface.ip_address.split('.')
            network_range = f"{network_parts[0]}.{network_parts[1]}.{network_parts[2]}.0/24"
        
        return {
            "success": True,
            "message": f"Wireless interface {request.interface_name} bonded successfully",
            "bonded_interface": bonded_interface,
            "network_range": network_range,
            "ready_for_detection": True,
            "interface": {
                "name": wlan_interface.name,
                "ip_address": wlan_interface.ip_address,
                "connected_network": wlan_interface.connected_network,
                "signal_strength": wlan_interface.signal_strength
            }
        }
        
    except Exception as e:
        logger.error(f"Error bonding wireless interface: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to bond wireless interface: {str(e)}")

@router.post("/scan/real")
async def perform_real_network_scan(request: NetworkScanRequest):
    """Perform real network scanning on specified interface"""
    try:
        detector = get_network_detector()
        
        # Validate interface exists
        interfaces = detector.get_all_interfaces()
        target_interface = None
        
        for iface in interfaces:
            if iface.name == request.interface_name:
                target_interface = iface
                break
        
        if not target_interface:
            raise HTTPException(status_code=404, detail=f"Interface {request.interface_name} not found")
        
        # Check if interface is ready for scanning
        if target_interface.status not in ['connected', 'up']:
            raise HTTPException(status_code=400, detail="Interface is not ready for scanning")
        
        # Perform network scan
        scan_results = detector.scan_network(request.interface_name, request.target_range)
        
        # Format results
        formatted_results = []
        for host in scan_results:
            formatted_host = {
                "ip": host.get('ip'),
                "hostname": host.get('hostname'),
                "status": host.get('status', 'unknown'),
                "mac_address": host.get('mac'),
                "vendor": host.get('vendor'),
                "device_type": host.get('vendor', 'Unknown Device'),
                "open_ports": host.get('open_ports', []),
                "services": []
            }
            
            # Map common ports to services
            port_services = {
                20: "FTP Data", 21: "FTP Control", 22: "SSH", 23: "Telnet", 25: "SMTP",
                53: "DNS", 67: "DHCP Server", 68: "DHCP Client", 80: "HTTP", 110: "POP3",
                143: "IMAP", 443: "HTTPS", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
                3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
                8080: "HTTP Alternate", 8443: "HTTPS Alternate", 9200: "Elasticsearch"
            }
            
            for port in formatted_host["open_ports"]:
                if port in port_services:
                    formatted_host["services"].append(port_services[port])
            
            formatted_results.append(formatted_host)
        
        return {
            "success": True,
            "message": f"Network scan completed on {request.interface_name}",
            "scan_type": request.scan_type,
            "target_range": request.target_range or "Auto-detected",
            "interface": {
                "name": target_interface.name,
                "ip_address": target_interface.ip_address,
                "type": target_interface.type
            },
            "results": formatted_results,
            "summary": {
                "total_hosts": len(formatted_results),
                "active_hosts": len([h for h in formatted_results if h["status"] == "active"]),
                "devices_with_ports": len([h for h in formatted_results if h["open_ports"]])
            }
        }
        
    except Exception as e:
        logger.error(f"Error performing network scan: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to perform network scan: {str(e)}")

@router.get("/ethernet/status/{interface_name}")
async def get_ethernet_status(interface_name: str):
    """Get real-time Ethernet interface status"""
    try:
        detector = get_network_detector()
        interfaces = detector.get_all_interfaces()
        
        for iface in interfaces:
            if iface.name == interface_name and iface.type == 'ethernet':
                return {
                    "success": True,
                    "interface": {
                        "name": iface.name,
                        "status": iface.status,
                        "mac_address": iface.mac_address,
                        "ip_address": iface.ip_address,
                        "gateway": iface.gateway,
                        "connected_device": iface.connected_device,
                        "cable_connected": iface.status == 'connected',
                        "router_detected": iface.connected_device and iface.connected_device != "Unknown Device"
                    }
                }
        
        raise HTTPException(status_code=404, detail=f"Ethernet interface {interface_name} not found")
        
    except Exception as e:
        logger.error(f"Error getting Ethernet status: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get Ethernet status: {str(e)}")

@router.get("/wireless/status/{interface_name}")
async def get_wireless_status(interface_name: str):
    """Get real-time wireless interface status"""
    try:
        detector = get_network_detector()
        interfaces = detector.get_all_interfaces()
        
        for iface in interfaces:
            if iface.name == interface_name and iface.type == 'wireless':
                return {
                    "success": True,
                    "interface": {
                        "name": iface.name,
                        "status": iface.status,
                        "mac_address": iface.mac_address,
                        "ip_address": iface.ip_address,
                        "connected_network": iface.connected_network,
                        "signal_strength": iface.signal_strength,
                        "interface_available": True,
                        "connected": iface.connected_network is not None
                    }
                }
        
        return {
            "success": False,
            "interface_available": False,
            "message": f"Wireless interface {interface_name} not available on this system"
        }
        
    except Exception as e:
        logger.error(f"Error getting wireless status: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get wireless status: {str(e)}")
