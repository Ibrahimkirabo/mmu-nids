#!/usr/bin/env python3
"""
Network Connection API Routes
Handles network interface connection and management
"""

from fastapi import APIRouter, HTTPException, BackgroundTasks
from pydantic import BaseModel
from typing import List, Dict, Optional
import logging

from ..core.network_connection import get_network_connection_manager, NetworkInterface, WirelessNetwork, InterfaceType, ConnectionStatus

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/network")

# Pydantic models
class NetworkInterfaceResponse(BaseModel):
    name: str
    type: str
    status: str
    ip_address: Optional[str]
    mac_address: str
    gateway: Optional[str]
    dns_servers: List[str]
    speed: str
    is_default_route: bool
    wireless_info: Optional[Dict] = None

class WirelessNetworkResponse(BaseModel):
    ssid: str
    bssid: str
    frequency: int
    signal_strength: int
    security: str
    channel: int
    quality: int

class EthernetConnectionRequest(BaseModel):
    interface_name: str

class WirelessConnectionRequest(BaseModel):
    interface_name: str
    ssid: str
    password: str = ""

class DisconnectionRequest(BaseModel):
    interface_name: str

@router.get("/interfaces", response_model=List[NetworkInterfaceResponse])
async def get_network_interfaces():
    """Get all available network interfaces with connection status"""
    try:
        manager = get_network_connection_manager()
        manager.refresh_interfaces()
        
        interfaces = []
        for iface in manager.get_available_interfaces():
            interfaces.append(NetworkInterfaceResponse(
                name=iface.name,
                type=iface.type.value,
                status=iface.status.value,
                ip_address=iface.ip_address,
                mac_address=iface.mac_address,
                gateway=iface.gateway,
                dns_servers=iface.dns_servers,
                speed=iface.speed,
                is_default_route=iface.is_default_route,
                wireless_info=iface.wireless_info
            ))
        
        return interfaces
        
    except Exception as e:
        logger.error(f"Error getting network interfaces: {e}")
        raise HTTPException(status_code=500, detail="Failed to get network interfaces")

@router.get("/interfaces/ethernet", response_model=List[NetworkInterfaceResponse])
async def get_ethernet_interfaces():
    """Get all Ethernet interfaces"""
    try:
        manager = get_network_connection_manager()
        interfaces = []
        
        for iface in manager.get_ethernet_interfaces():
            # Check cable status
            cable_connected = manager.check_ethernet_cable(iface.name)
            
            interfaces.append(NetworkInterfaceResponse(
                name=iface.name,
                type=iface.type.value,
                status=iface.status.value,
                ip_address=iface.ip_address,
                mac_address=iface.mac_address,
                gateway=iface.gateway,
                dns_servers=iface.dns_servers,
                speed=iface.speed,
                is_default_route=iface.is_default_route,
                wireless_info={"cable_connected": cable_connected}
            ))
        
        return interfaces
        
    except Exception as e:
        logger.error(f"Error getting Ethernet interfaces: {e}")
        raise HTTPException(status_code=500, detail="Failed to get Ethernet interfaces")

@router.get("/interfaces/wireless", response_model=List[NetworkInterfaceResponse])
async def get_wireless_interfaces():
    """Get all wireless interfaces"""
    try:
        manager = get_network_connection_manager()
        interfaces = []
        
        for iface in manager.get_wireless_interfaces():
            interfaces.append(NetworkInterfaceResponse(
                name=iface.name,
                type=iface.type.value,
                status=iface.status.value,
                ip_address=iface.ip_address,
                mac_address=iface.mac_address,
                gateway=iface.gateway,
                dns_servers=iface.dns_servers,
                speed=iface.speed,
                is_default_route=iface.is_default_route,
                wireless_info=iface.wireless_info
            ))
        
        return interfaces
        
    except Exception as e:
        logger.error(f"Error getting wireless interfaces: {e}")
        raise HTTPException(status_code=500, detail="Failed to get wireless interfaces")

@router.get("/wireless/scan/{interface_name}", response_model=List[WirelessNetworkResponse])
async def scan_wireless_networks(interface_name: str):
    """Scan for available wireless networks on an interface"""
    try:
        manager = get_network_connection_manager()
        
        # Check if interface exists and is wireless
        interfaces = manager.get_available_interfaces()
        iface = None
        for i in interfaces:
            if i.name == interface_name:
                iface = i
                break
        
        if not iface:
            raise HTTPException(status_code=404, detail=f"Interface {interface_name} not found")
        
        if iface.type != InterfaceType.WIRELESS:
            raise HTTPException(status_code=400, detail=f"Interface {interface_name} is not wireless")
        
        # Scan for networks
        networks = manager.scan_wireless_networks(interface_name)
        
        response_networks = []
        for network in networks:
            response_networks.append(WirelessNetworkResponse(
                ssid=network.ssid,
                bssid=network.bssid,
                frequency=network.frequency,
                signal_strength=network.signal_strength,
                security=network.security,
                channel=network.channel,
                quality=network.quality
            ))
        
        return response_networks
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error scanning wireless networks: {e}")
        raise HTTPException(status_code=500, detail="Failed to scan wireless networks")

@router.post("/connect/ethernet")
async def connect_ethernet(request: EthernetConnectionRequest):
    """Connect to Ethernet interface"""
    try:
        manager = get_network_connection_manager()
        
        # Check if interface exists and is Ethernet
        interfaces = manager.get_available_interfaces()
        iface = None
        for i in interfaces:
            if i.name == request.interface_name:
                iface = i
                break
        
        if not iface:
            raise HTTPException(status_code=404, detail=f"Interface {request.interface_name} not found")
        
        if iface.type != InterfaceType.ETHERNET:
            raise HTTPException(status_code=400, detail=f"Interface {request.interface_name} is not Ethernet")
        
        # Check if cable is connected
        if not manager.check_ethernet_cable(request.interface_name):
            raise HTTPException(status_code=400, detail="Ethernet cable is not connected")
        
        # Connect to interface
        success = manager.connect_ethernet(request.interface_name)
        
        if success:
            # Get updated interface status
            updated_iface = manager.get_interface_status(request.interface_name)
            return {
                "message": f"Successfully connected to {request.interface_name}",
                "status": "connected",
                "ip_address": updated_iface.ip_address if updated_iface else None,
                "gateway": updated_iface.gateway if updated_iface else None
            }
        else:
            raise HTTPException(status_code=500, detail="Failed to connect to Ethernet interface")
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error connecting to Ethernet: {e}")
        raise HTTPException(status_code=500, detail="Failed to connect to Ethernet interface")

@router.post("/connect/wireless")
async def connect_wireless(request: WirelessConnectionRequest):
    """Connect to wireless network"""
    try:
        manager = get_network_connection_manager()
        
        # Check if interface exists and is wireless
        interfaces = manager.get_available_interfaces()
        iface = None
        for i in interfaces:
            if i.name == request.interface_name:
                iface = i
                break
        
        if not iface:
            raise HTTPException(status_code=404, detail=f"Interface {request.interface_name} not found")
        
        if iface.type != InterfaceType.WIRELESS:
            raise HTTPException(status_code=400, detail=f"Interface {request.interface_name} is not wireless")
        
        # Connect to wireless network
        success = manager.connect_wireless(request.interface_name, request.ssid, request.password)
        
        if success:
            # Get updated interface status
            updated_iface = manager.get_interface_status(request.interface_name)
            return {
                "message": f"Successfully connected to {request.ssid}",
                "status": "connected",
                "ip_address": updated_iface.ip_address if updated_iface else None,
                "gateway": updated_iface.gateway if updated_iface else None
            }
        else:
            raise HTTPException(status_code=500, detail="Failed to connect to wireless network")
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error connecting to wireless network: {e}")
        raise HTTPException(status_code=500, detail="Failed to connect to wireless network")

@router.post("/disconnect")
async def disconnect_interface(request: DisconnectionRequest):
    """Disconnect from network interface"""
    try:
        manager = get_network_connection_manager()
        
        # Check if interface exists
        interfaces = manager.get_available_interfaces()
        iface = None
        for i in interfaces:
            if i.name == request.interface_name:
                iface = i
                break
        
        if not iface:
            raise HTTPException(status_code=404, detail=f"Interface {request.interface_name} not found")
        
        # Disconnect from interface
        success = manager.disconnect_interface(request.interface_name)
        
        if success:
            return {
                "message": f"Successfully disconnected from {request.interface_name}",
                "status": "disconnected"
            }
        else:
            raise HTTPException(status_code=500, detail="Failed to disconnect from interface")
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error disconnecting from interface: {e}")
        raise HTTPException(status_code=500, detail="Failed to disconnect from interface")

@router.get("/status/{interface_name}")
async def get_interface_status(interface_name: str):
    """Get current status of a specific interface"""
    try:
        manager = get_network_connection_manager()
        iface = manager.get_interface_status(interface_name)
        
        if not iface:
            raise HTTPException(status_code=404, detail=f"Interface {interface_name} not found")
        
        # Additional status checks
        cable_connected = None
        if iface.type == InterfaceType.ETHERNET:
            cable_connected = manager.check_ethernet_cable(interface_name)
        
        return {
            "name": iface.name,
            "type": iface.type.value,
            "status": iface.status.value,
            "ip_address": iface.ip_address,
            "mac_address": iface.mac_address,
            "gateway": iface.gateway,
            "dns_servers": iface.dns_servers,
            "speed": iface.speed,
            "is_default_route": iface.is_default_route,
            "cable_connected": cable_connected,
            "wireless_info": iface.wireless_info
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting interface status: {e}")
        raise HTTPException(status_code=500, detail="Failed to get interface status")

@router.get("/connection-guide")
async def get_connection_guide():
    """Get connection guide for different interface types"""
    try:
        manager = get_network_connection_manager()
        
        ethernet_interfaces = manager.get_ethernet_interfaces()
        wireless_interfaces = manager.get_wireless_interfaces()
        
        guide = {
            "ethernet": {
                "available": len(ethernet_interfaces) > 0,
                "interfaces": [],
                "instructions": [
                    "1. Connect Ethernet cable to the interface",
                    "2. Select the interface from the dropdown",
                    "3. Click 'Connect Ethernet'",
                    "4. Wait for IP address assignment",
                    "5. Start NIDS monitoring"
                ]
            },
            "wireless": {
                "available": len(wireless_interfaces) > 0,
                "interfaces": [],
                "instructions": [
                    "1. Select wireless interface from dropdown",
                    "2. Click 'Scan Networks' to find available networks",
                    "3. Select network from the list",
                    "4. Enter password if required",
                    "5. Click 'Connect Wireless'",
                    "6. Wait for connection",
                    "7. Start NIDS monitoring"
                ]
            }
        }
        
        # Add interface details
        for iface in ethernet_interfaces:
            cable_connected = manager.check_ethernet_cable(iface.name)
            guide["ethernet"]["interfaces"].append({
                "name": iface.name,
                "status": iface.status.value,
                "cable_connected": cable_connected,
                "mac_address": iface.mac_address
            })
        
        for iface in wireless_interfaces:
            guide["wireless"]["interfaces"].append({
                "name": iface.name,
                "status": iface.status.value,
                "mac_address": iface.mac_address
            })
        
        return guide
        
    except Exception as e:
        logger.error(f"Error getting connection guide: {e}")
        raise HTTPException(status_code=500, detail="Failed to get connection guide")
