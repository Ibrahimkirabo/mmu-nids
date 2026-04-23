#!/usr/bin/env python3
"""
Alerts API Routes
Enhanced routes for alert management
"""

from fastapi import APIRouter, HTTPException, BackgroundTasks
from pydantic import BaseModel
from typing import List, Dict, Optional
import logging

from ..core.enhanced_alerts import get_alert_manager, EnhancedAlert, AlertSeverity, AlertType

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/alerts")

# Pydantic models
class AlertResponse(BaseModel):
    id: str
    timestamp: str
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    alert_type: str
    severity: str
    confidence: float
    description: str
    details: Dict
    is_resolved: bool
    resolved_at: Optional[str]
    resolved_by: Optional[str]

class AlertResolutionRequest(BaseModel):
    alert_id: str
    resolution_notes: str
    resolved_by: str

@router.get("/recent", response_model=List[AlertResponse])
async def get_recent_alerts(limit: int = 50):
    """Get recent alerts with enhanced information"""
    try:
        alert_manager = get_alert_manager()
        alerts = alert_manager.get_recent_alerts(limit)
        
        response_alerts = []
        for alert in alerts:
            response_alerts.append(AlertResponse(
                id=alert.id,
                timestamp=alert.timestamp.isoformat(),
                source_ip=alert.source_ip,
                destination_ip=alert.destination_ip,
                source_port=alert.source_port,
                destination_port=alert.destination_port,
                protocol=alert.protocol.value,
                alert_type=alert.alert_type.value,
                severity=alert.severity.value,
                confidence=alert.confidence,
                description=alert.description,
                details=alert.details,
                is_resolved=alert.is_resolved,
                resolved_at=alert.resolved_at.isoformat() if alert.resolved_at else None,
                resolved_by=alert.resolved_by
            ))
        
        return response_alerts
        
    except Exception as e:
        logger.error(f"Error getting recent alerts: {e}")
        raise HTTPException(status_code=500, detail="Failed to get recent alerts")

@router.get("/{alert_id}")
async def get_alert_details(alert_id: str):
    """Get detailed information about a specific alert"""
    try:
        alert_manager = get_alert_manager()
        
        # Find the alert
        alert = None
        for a in alert_manager.alerts:
            if a.id == alert_id:
                alert = a
                break
        
        if not alert:
            raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
        
        # Get interface information
        from ..core.network_interface import get_network_manager
        network_manager = get_network_manager()
        interface_stats = {}
        if network_manager.get_monitoring_interface():
            interface_stats = network_manager.get_interface_stats(
                network_manager.get_monitoring_interface().name
            )
        
        # Get related alerts (same source IP)
        related_alerts = [
            a for a in alert_manager.alerts 
            if a.source_ip == alert.source_ip and a.id != alert_id
        ]
        
        return {
            "alert": alert_manager.to_dict(alert),
            "interface_stats": interface_stats,
            "related_alerts": [alert_manager.to_dict(a) for a in related_alerts[:5]],
            "recommended_actions": get_recommended_actions(alert),
            "threat_intelligence": get_threat_intelligence(alert.source_ip)
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting alert details: {e}")
        raise HTTPException(status_code=500, detail="Failed to get alert details")

@router.post("/resolve")
async def resolve_alert(request: AlertResolutionRequest):
    """Resolve an alert with resolution notes"""
    try:
        alert_manager = get_alert_manager()
        
        if not alert_manager.resolve_alert(request.alert_id, request.resolved_by):
            raise HTTPException(status_code=404, detail=f"Alert {request.alert_id} not found")
        
        return {"message": f"Alert {request.alert_id} resolved", "status": "success"}
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error resolving alert: {e}")
        raise HTTPException(status_code=500, detail="Failed to resolve alert")

def get_recommended_actions(alert) -> List[str]:
    """Get recommended actions for an alert"""
    actions = []
    
    if alert.severity == AlertSeverity.CRITICAL:
        actions.append("Immediate: Block source IP address")
        actions.append("Escalate to security team")
    
    if alert.alert_type == AlertType.DDOS:
        actions.append("Enable rate limiting")
        actions.append("Contact ISP for mitigation")
    
    if alert.alert_type == AlertType.BRUTE_FORCE:
        actions.append("Block source IP temporarily")
        actions.append("Strengthen authentication")
    
    if alert.alert_type == AlertType.SCAN:
        actions.append("Monitor for follow-up attacks")
        actions.append("Review firewall rules")
    
    return actions

def get_threat_intelligence(source_ip: str) -> Dict:
    """Get threat intelligence for a source IP"""
    # This would integrate with threat intelligence feeds
    # For now, return basic information
    return {
        "reputation": "unknown",
        "known_malicious": False,
        "geolocation": "unknown",
        "asn": "unknown",
        "first_seen": None,
        "last_seen": None
    }
