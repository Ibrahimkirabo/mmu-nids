#!/usr/bin/env python3
"""
Dashboard API Routes
Enhanced routes for dashboard functionality
"""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import List, Dict, Optional
import logging

from ..core.enhanced_alerts import get_alert_manager
from ..core.realtime_analyzer import get_real_time_analyzer
from ..core.network_interface import get_network_manager

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api")

# Pydantic models
class SoundSettingsRequest(BaseModel):
    enabled: bool

class PortScanRequest(BaseModel):
    target_ip: str
    port_range: str
    scan_type: str = "tcp"
    timeout: int = 5

@router.get("/dashboard/summary")
async def get_dashboard_summary():
    """Get comprehensive dashboard summary"""
    try:
        alert_manager = get_alert_manager()
        analyzer = get_real_time_analyzer()
        network_manager = get_network_manager()
        
        # Alert statistics
        alert_stats = alert_manager.get_alert_statistics()
        
        # System health
        monitoring_status = analyzer.get_analysis_status()
        
        # Network interface info
        monitoring_interface = network_manager.get_monitoring_interface()
        
        # Recent activity
        recent_alerts = alert_manager.get_recent_alerts(10)
        active_flows = analyzer.get_active_flows()
        
        return {
            "alerts": {
                "total": alert_stats['total_alerts'],
                "unresolved": alert_stats['unresolved_alerts'],
                "severity_breakdown": alert_stats['severity_breakdown'],
                "protocol_breakdown": alert_stats['protocol_breakdown'],
                "recent": [alert_manager.to_dict(alert) for alert in recent_alerts]
            },
            "system_health": {
                "monitoring_active": monitoring_status['is_running'],
                "monitoring_interface": monitoring_interface.name if monitoring_interface else None,
                "active_flows": len(active_flows),
                "connection_rate": monitoring_status['connection_rate'],
                "last_analysis": monitoring_status['last_analysis']
            },
            "network": {
                "monitoring_interface": {
                    "name": monitoring_interface.name if monitoring_interface else None,
                    "ip_address": monitoring_interface.ip_address if monitoring_interface else None,
                    "type": monitoring_interface.type if monitoring_interface else None
                } if monitoring_interface else None
            },
            "threat_level": calculate_threat_level(alert_stats)
        }
        
    except Exception as e:
        logger.error(f"Error getting dashboard summary: {e}")
        raise HTTPException(status_code=500, detail="Failed to get dashboard summary")

@router.post("/settings/sound")
async def update_sound_settings(request: SoundSettingsRequest):
    """Update sound notification settings"""
    try:
        alert_manager = get_alert_manager()
        alert_manager.sound_manager.toggle_sound(request.enabled)
        
        return {"message": f"Sound notifications {'enabled' if request.enabled else 'disabled'}", "status": "success"}
        
    except Exception as e:
        logger.error(f"Error updating sound settings: {e}")
        raise HTTPException(status_code=500, detail="Failed to update sound settings")

@router.post("/scan/port")
async def scan_ports(request: PortScanRequest):
    """Perform port scanning on target"""
    try:
        # This would integrate with the existing network scanner
        from ..core.network_scanner import NetworkScanner
        from ..core.enhanced_alerts import AlertType
        
        scanner = NetworkScanner()
        
        # Parse port range
        if '-' in request.port_range:
            start_port, end_port = map(int, request.port_range.split('-'))
        else:
            start_port = end_port = int(request.port_range)
        
        # Perform scan
        results = scanner.scan_ports(
            target_ip=request.target_ip,
            start_port=start_port,
            end_port=end_port,
            scan_type=request.scan_type,
            timeout=request.timeout
        )
        
        # Create alerts for suspicious findings
        if results.get('open_ports'):
            alert_manager = get_alert_manager()
            alert = alert_manager.create_alert(
                source_ip=request.target_ip,
                destination_ip="scanner",
                source_port=0,
                destination_port=0,
                alert_type=AlertType.SCAN,
                confidence=0.7,
                description=f"Port scan results: {len(results['open_ports'])} open ports on {request.target_ip}",
                details={
                    "open_ports": results['open_ports'],
                    "scan_type": request.scan_type,
                    "scan_range": request.port_range
                }
            )
        
        return {
            "target": request.target_ip,
            "scan_type": request.scan_type,
            "port_range": request.port_range,
            "results": results,
            "scan_time": results.get('scan_time', 0)
        }
        
    except Exception as e:
        logger.error(f"Error performing port scan: {e}")
        raise HTTPException(status_code=500, detail="Failed to perform port scan")

def calculate_threat_level(alert_stats: Dict) -> str:
    """Calculate overall threat level"""
    total_alerts = alert_stats['total_alerts']
    unresolved_alerts = alert_stats['unresolved_alerts']
    severity_breakdown = alert_stats['severity_breakdown']
    
    if severity_breakdown.get('critical', 0) > 0:
        return "CRITICAL"
    elif severity_breakdown.get('high', 0) > 5:
        return "HIGH"
    elif severity_breakdown.get('medium', 0) > 10:
        return "MEDIUM"
    else:
        return "LOW"
