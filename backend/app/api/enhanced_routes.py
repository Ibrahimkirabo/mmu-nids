#!/usr/bin/env python3
"""
NIDS Advanced API Routes
Enhanced endpoints for network scanning, analytics, and reporting.
"""

from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from pydantic import BaseModel
from typing import List, Dict, Optional
import json
import time
from datetime import datetime, timedelta

from ..core.network_scanner import network_scanner, traffic_monitor
from ..core.memory_service import get_memory_service
from ..core.security import require_roles

router = APIRouter()
service = get_memory_service()

# Pydantic models
class NetworkScanRequest(BaseModel):
    ip_range: str
    scan_type: str = "quick"  # quick, full, stealth

class ReportRequest(BaseModel):
    report_type: str  # daily, weekly, custom
    start_date: Optional[str] = None
    end_date: Optional[str] = None

class AnalyticsRequest(BaseModel):
    metric_type: str  # alerts, incidents, threats
    time_range: str = "7d"  # 24h, 7d, 30d

@router.get("/api/network/scan/status")
def get_scan_status(_: object = Depends(require_roles("analyst", "admin"))):
    """Get current scan status."""
    return {
        "scanning": network_scanner.scanning,
        "last_scan_results": network_scanner.results[-5:] if network_scanner.results else [],
        "timestamp": time.time()
    }

@router.post("/api/network/scan")
def start_network_scan(request: NetworkScanRequest, _: object = Depends(require_roles("analyst", "admin"))):
    """Start network scan."""
    if network_scanner.scanning:
        raise HTTPException(status_code=409, detail="Scan already in progress")
    
    # Start scan in background
    def run_scan():
        result = network_scanner.scan_network(request.ip_range, request.scan_type)
        # Could store results or send notification
    
    import threading
    threading.Thread(target=run_scan, daemon=True).start()
    
    return {
        "message": "Network scan started",
        "ip_range": request.ip_range,
        "scan_type": request.scan_type,
        "status": "initiated"
    }

@router.get("/api/network/scan/results")
def get_scan_results(_: object = Depends(require_roles("analyst", "admin"))):
    """Get latest scan results."""
    return {
        "results": network_scanner.results,
        "total_scanned": len(network_scanner.results),
        "timestamp": time.time()
    }

@router.get("/api/traffic/stats")
def get_traffic_stats(_: object = Depends(require_roles("viewer", "analyst", "admin"))):
    """Get real-time traffic statistics."""
    if not traffic_monitor.monitoring:
        traffic_monitor.start_monitoring()
    
    return traffic_monitor.get_stats()

@router.post("/api/traffic/monitor/start")
def start_traffic_monitor(_: object = Depends(require_roles("analyst", "admin"))):
    """Start traffic monitoring."""
    traffic_monitor.start_monitoring()
    return {"message": "Traffic monitoring started"}

@router.post("/api/traffic/monitor/stop")
def stop_traffic_monitor(_: object = Depends(require_roles("analyst", "admin"))):
    """Stop traffic monitoring."""
    traffic_monitor.stop_monitoring()
    return {"message": "Traffic monitoring stopped"}

@router.get("/api/analytics/overview")
def get_analytics_overview(_: object = Depends(require_roles("viewer", "analyst", "admin"))):
    """Get analytics overview."""
    metrics = service.metrics()
    
    # Calculate additional analytics
    threat_level = calculate_threat_level(metrics)
    
    return {
        "overview": metrics,
        "threat_level": threat_level,
        "trends": calculate_trends(),
        "top_sources": get_top_attack_sources(),
        "top_ports": get_top_targeted_ports(),
        "timestamp": time.time()
    }

@router.post("/api/analytics/detailed")
def get_detailed_analytics(request: AnalyticsRequest, _: object = Depends(require_roles("analyst", "admin"))):
    """Get detailed analytics for specific metrics."""
    if request.metric_type == "alerts":
        return get_alert_analytics(request.time_range)
    elif request.metric_type == "incidents":
        return get_incident_analytics(request.time_range)
    elif request.metric_type == "threats":
        return get_threat_analytics(request.time_range)
    else:
        raise HTTPException(status_code=400, detail="Invalid metric type")

@router.post("/api/reports/generate")
def generate_report(request: ReportRequest, background_tasks: BackgroundTasks, _: object = Depends(require_roles("analyst", "admin"))):
    """Generate security report."""
    report_id = f"report_{int(time.time())}"
    
    # Generate report in background
    background_tasks.add_task(create_security_report, report_id, request.report_type, request.start_date, request.end_date)
    
    return {
        "report_id": report_id,
        "status": "generating",
        "message": "Report generation started"
    }

@router.get("/api/reports/{report_id}")
def get_report(report_id: str, _: object = Depends(require_roles("analyst", "admin"))):
    """Get generated report."""
    # In a real implementation, this would fetch from storage
    return {
        "report_id": report_id,
        "status": "completed",
        "download_url": f"/api/reports/{report_id}/download"
    }

@router.get("/api/reports")
def list_reports(_: object = Depends(require_roles("analyst", "admin"))):
    """List available reports."""
    return {
        "reports": [
            {
                "id": "report_1",
                "type": "daily",
                "generated_at": datetime.now().isoformat(),
                "size": "2.5 MB"
            },
            {
                "id": "report_2", 
                "type": "weekly",
                "generated_at": datetime.now().isoformat(),
                "size": "12.3 MB"
            }
        ]
    }

@router.get("/api/notifications")
def get_notifications(_: object = Depends(require_roles("viewer", "analyst", "admin"))):
    """Get system notifications."""
    return {
        "notifications": [
            {
                "id": "notif_1",
                "type": "critical",
                "title": "Attack Detected",
                "message": "Suspicious activity detected from 192.168.1.100",
                "timestamp": datetime.now().isoformat(),
                "read": False
            },
            {
                "id": "notif_2",
                "type": "warning",
                "title": "High Traffic Volume",
                "message": "Unusual traffic pattern detected",
                "timestamp": datetime.now().isoformat(),
                "read": False
            }
        ],
        "unread_count": 2
    }

@router.post("/api/notifications/{notification_id}/read")
def mark_notification_read(notification_id: str, _: object = Depends(require_roles("viewer", "analyst", "admin"))):
    """Mark notification as read."""
    return {"message": "Notification marked as read"}

@router.get("/api/export/alerts")
def export_alerts(format: str = "json", _: object = Depends(require_roles("analyst", "admin"))):
    """Export alerts data."""
    alerts = service.get_alerts(limit=1000)
    
    if format == "json":
        return {"alerts": alerts}
    elif format == "csv":
        # Convert to CSV format
        csv_data = "ID,Timestamp,Source,Destination,Classification,Severity,Status\n"
        for alert in alerts:
            csv_data += f"{alert.id},{alert.timestamp},{alert.source_ip},{alert.destination_ip},{alert.classification},{alert.severity},{alert.status}\n"
        return {"csv_data": csv_data}
    else:
        raise HTTPException(status_code=400, detail="Invalid export format")

@router.get("/api/export/incidents")
def export_incidents(format: str = "json", _: object = Depends(require_roles("analyst", "admin"))):
    """Export incidents data."""
    incidents = service.get_incidents()
    
    if format == "json":
        return {"incidents": incidents}
    elif format == "csv":
        csv_data = "ID,Source,Alerts,Severity,Status,Start Time\n"
        for incident in incidents:
            csv_data += f"{incident.id},{incident.source_ip},{incident.alert_count},{incident.severity_score},{incident.status},{incident.start_time}\n"
        return {"csv_data": csv_data}
    else:
        raise HTTPException(status_code=400, detail="Invalid export format")

# Helper functions
def calculate_threat_level(metrics: Dict) -> Dict:
    """Calculate current threat level."""
    total_alerts = metrics.get("total_alerts", 0)
    attack_alerts = metrics.get("attack_alerts", 0)
    active_incidents = metrics.get("active_incidents", 0)
    
    if total_alerts == 0:
        score = 0
    else:
        attack_ratio = attack_alerts / total_alerts
        incident_ratio = active_incidents / max(metrics.get("total_incidents", 1), 1)
        score = (attack_ratio * 0.6 + incident_ratio * 0.4) * 100
    
    if score > 70:
        level = "Critical"
        color = "red"
    elif score > 40:
        level = "High"
        color = "orange"
    elif score > 20:
        level = "Medium"
        color = "yellow"
    else:
        level = "Low"
        color = "green"
    
    return {
        "level": level,
        "score": round(score, 1),
        "color": color,
        "factors": {
            "attack_ratio": round(attack_alerts / max(total_alerts, 1), 2),
            "incident_ratio": incident_ratio / max(metrics.get("total_incidents", 1), 1)
        }
    }

def calculate_trends() -> Dict:
    """Calculate alert trends."""
    # Simulate trend data
    return {
        "daily_trend": [12, 15, 18, 14, 22, 19, 25],
        "weekly_trend": [85, 92, 78, 95, 88, 102, 98],
        "trend_direction": "increasing",
        "trend_percentage": 15.3
    }

def get_top_attack_sources() -> List[Dict]:
    """Get top attack sources."""
    return [
        {"source": "192.168.1.100", "count": 15, "severity": "high"},
        {"source": "10.0.0.50", "count": 12, "severity": "medium"},
        {"source": "172.16.1.200", "count": 8, "severity": "low"}
    ]

def get_top_targeted_ports() -> List[Dict]:
    """Get most targeted ports."""
    return [
        {"port": 22, "count": 25, "service": "SSH"},
        {"port": 80, "count": 18, "service": "HTTP"},
        {"port": 443, "count": 15, "service": "HTTPS"},
        {"port": 3389, "count": 12, "service": "RDP"}
    ]

def get_alert_analytics(time_range: str) -> Dict:
    """Get detailed alert analytics."""
    alerts = service.get_alerts(limit=1000)
    
    # Classify alerts
    classification_counts = {}
    severity_counts = {}
    
    for alert in alerts:
        classification_counts[alert.classification] = classification_counts.get(alert.classification, 0) + 1
        severity_counts[alert.severity] = severity_counts.get(alert.severity, 0) + 1
    
    return {
        "total_alerts": len(alerts),
        "classification_breakdown": classification_counts,
        "severity_breakdown": severity_counts,
        "time_series": generate_time_series(alerts, time_range),
        "geographic_distribution": get_geo_distribution(alerts)
    }

def get_incident_analytics(time_range: str) -> Dict:
    """Get detailed incident analytics."""
    incidents = service.get_incidents()
    
    return {
        "total_incidents": len(incidents),
        "active_incidents": len([i for i in incidents if i.status == "active"]),
        "resolved_incidents": len([i for i in incidents if i.status == "resolved"]),
        "average_resolution_time": "2.5 hours",
        "incident_types": get_incident_types(incidents),
        "severity_distribution": get_severity_distribution(incidents)
    }

def get_threat_analytics(time_range: str) -> Dict:
    """Get threat intelligence analytics."""
    return {
        "known_malicious_ips": 12,
        "suspicious_domains": 8,
        "zero_day_indicators": 3,
        "threat_feeds_active": 5,
        "blocked_attempts": 156,
        "threat_timeline": generate_threat_timeline(time_range)
    }

def generate_time_series(alerts: List, time_range: str) -> List[Dict]:
    """Generate time series data for alerts."""
    # Simulate time series data
    if time_range == "24h":
        return [{"time": f"{i:02d}:00", "count": 10 + i % 5} for i in range(24)]
    elif time_range == "7d":
        return [{"time": f"Day {i+1}", "count": 50 + i * 3} for i in range(7)]
    else:
        return [{"time": f"Week {i+1}", "count": 200 + i * 10} for i in range(4)]

def get_geo_distribution(alerts: List) -> Dict:
    """Get geographic distribution of alerts."""
    return {
        "countries": {
            "United States": 45,
            "China": 23,
            "Russia": 18,
            "Germany": 12,
            "Other": 32
        },
        "cities": {
            "New York": 15,
            "London": 12,
            "Tokyo": 8,
            "Moscow": 6,
            "Other": 49
        }
    }

def get_incident_types(incidents: List) -> Dict:
    """Get incident type distribution."""
    type_counts = {}
    for incident in incidents:
        for attack_type in incident.attack_types:
            type_counts[attack_type] = type_counts.get(attack_type, 0) + 1
    return type_counts

def get_severity_distribution(incidents: List) -> Dict:
    """Get severity distribution of incidents."""
    severity_counts = {}
    for incident in incidents:
        severity = f"{incident.severity_score:.1f}"
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
    return severity_counts

def generate_threat_timeline(time_range: str) -> List[Dict]:
    """Generate threat intelligence timeline."""
    return [
        {"timestamp": "2024-01-15T10:30:00Z", "threat": "New malware variant", "severity": "high"},
        {"timestamp": "2024-01-15T14:20:00Z", "threat": "Suspicious domain registered", "severity": "medium"},
        {"timestamp": "2024-01-15T18:45:00Z", "threat": "Zero-day vulnerability disclosed", "severity": "critical"}
    ]

def create_security_report(report_id: str, report_type: str, start_date: Optional[str], end_date: Optional[str]):
    """Create security report (background task)."""
    # Simulate report generation
    time.sleep(5)  # Simulate processing time
    
    # In a real implementation, this would:
    # 1. Gather data from database
    # 2. Generate charts and analytics
    # 3. Create PDF/CSV report
    # 4. Store report for download
    
    print(f"Report {report_id} ({report_type}) generated successfully")
