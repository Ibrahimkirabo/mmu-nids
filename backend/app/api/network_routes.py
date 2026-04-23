#!/usr/bin/env python3
"""
Network Interface API Routes
Enhanced routes for network interface management and advanced features
"""

from fastapi import APIRouter, HTTPException, BackgroundTasks, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel
from typing import List, Dict, Optional
import logging
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from datetime import datetime
from ipaddress import ip_network, ip_address

from ..core.network_interface import (
    get_network_manager,
    NetworkInterface,
    is_interface_promiscuous,
    set_interface_promiscuous,
    promisc_sudoers_setup_command,
)
from ..core.enhanced_alerts import get_alert_manager, EnhancedAlert, AlertSeverity, AlertType
from ..core.realtime_analyzer import get_real_time_analyzer
from ..core.real_network_detection import get_network_detector
from ..core.memory_service import get_memory_service

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/network")
PCAPS_DIR = Path(__file__).resolve().parents[3] / "data" / "pcaps"


def _monitor_iface_name() -> str | None:
    analyzer = get_real_time_analyzer()
    nm = get_network_manager()
    iface = nm.get_monitoring_interface()
    if iface:
        return iface.name
    status = analyzer.get_analysis_status()
    return status.get("monitoring_interface")


def _python_exe() -> str:
    """Return the real (symlink-resolved) Python interpreter path for setcap."""
    raw = sys.executable or "/usr/bin/python3"
    return os.path.realpath(raw)


def _setcap_bin() -> str:
    """Return the full path to the setcap binary."""
    return shutil.which("setcap") or "/usr/sbin/setcap"


def _has_raw_socket() -> bool:
    """Return True if the current process can open a raw (AF_PACKET) socket."""
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        s.close()
        return True
    except PermissionError:
        return False
    except Exception:
        return False


def _current_user() -> str:
    import pwd
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except Exception:
        return os.environ.get("USER") or os.environ.get("LOGNAME") or "$(whoami)"


def _sudoers_line() -> str:
    """
    Sudoers rule that allows the current user to run setcap with ANY arguments,
    no password required.  No argument locking avoids whitespace-mismatch failures.
    """
    user = _current_user()
    setcap = _setcap_bin()
    return f"{user} ALL=(root) NOPASSWD: {setcap}"


def _setup_once_command() -> str:
    """One-shot terminal command the user runs once to enable password-free setcap forever."""
    drop_in = "/etc/sudoers.d/nids_capture"
    line = _sudoers_line()
    return (
        f'echo "{line}" | sudo tee {drop_in} '
        f"&& sudo chmod 0440 {drop_in} "
        f"&& sudo visudo -c -f {drop_in}"
    )

# Pydantic models
class NetworkInterfaceResponse(BaseModel):
    name: str
    type: str
    ip_address: str
    netmask: str
    gateway: str
    is_active: bool
    speed: str
    mac_address: str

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

class PortScanRequest(BaseModel):
    target_ip: str
    port_range: str
    scan_type: str = "tcp"
    timeout: int = 5

class AlertResolutionRequest(BaseModel):
    alert_id: str
    resolution_notes: str
    resolved_by: str

class SoundSettingsRequest(BaseModel):
    enabled: bool


class PromiscuousRequest(BaseModel):
    enabled: bool

@router.get("/interfaces", response_model=List[NetworkInterfaceResponse])
async def get_network_interfaces():
    """Get all available network interfaces"""
    try:
        network_manager = get_network_manager()
        network_manager.refresh_interfaces()
        
        interfaces = []
        for iface in network_manager.get_active_interfaces():
            interfaces.append(NetworkInterfaceResponse(
                name=iface.name,
                type=iface.type,
                ip_address=iface.ip_address,
                netmask=iface.netmask,
                gateway=iface.gateway,
                is_active=iface.is_active,
                speed=iface.speed,
                mac_address=iface.mac_address
            ))
        
        return interfaces
        
    except Exception as e:
        logger.error(f"Error getting network interfaces: {e}")
        raise HTTPException(status_code=500, detail="Failed to get network interfaces")

@router.post("/interface/{interface_name}/start")
async def start_monitoring(
    interface_name: str,
    promisc: bool = Query(
        True,
        description="Enable promiscuous mode on the NIC (recommended for SPAN/mirrored traffic).",
    ),
):
    """Start monitoring on specified network interface"""
    try:
        network_manager = get_network_manager()

        if not network_manager.set_monitoring_interface(interface_name):
            raise HTTPException(status_code=400, detail=f"Failed to set monitoring interface to {interface_name}")

        promisc_ok = True
        promisc_err = ""
        if promisc:
            promisc_ok, promisc_err = network_manager.apply_promisc_for_capture(
                interface_name, enable=True
            )
            if not promisc_ok:
                logger.warning(
                    "Promiscuous mode not applied on %s: %s (capture may miss non-local frames)",
                    interface_name,
                    promisc_err,
                )

        analyzer = get_real_time_analyzer()
        if not analyzer.start_analysis(interface_name):
            if promisc and promisc_ok:
                network_manager.restore_promisc_after_capture(interface_name)
            raise HTTPException(status_code=500, detail="Failed to start real-time analysis")

        return {
            "message": f"Started monitoring on {interface_name}",
            "status": "success",
            "promisc": {
                "requested": promisc,
                "applied_ok": promisc_ok if promisc else None,
                "error": promisc_err if promisc and not promisc_ok else None,
            },
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error starting monitoring: {e}")
        raise HTTPException(status_code=500, detail="Failed to start monitoring")

@router.post("/interface/{interface_name}/stop")
async def stop_monitoring(interface_name: str):
    """Stop monitoring on specified network interface"""
    try:
        network_manager = get_network_manager()
        analyzer = get_real_time_analyzer()
        iface = network_manager.get_monitoring_interface()
        analyzer.stop_analysis()
        if iface:
            network_manager.restore_promisc_after_capture(iface.name)

        return {"message": f"Stopped monitoring on {interface_name}", "status": "success"}

    except Exception as e:
        logger.error(f"Error stopping monitoring: {e}")
        raise HTTPException(status_code=500, detail="Failed to stop monitoring")


@router.get("/promisc/permission")
async def get_promisc_permission():
    """
    Check whether the backend can set promiscuous mode without a password,
    and return the one-time setup command if not.
    """
    # Try a no-op: set promisc on lo (loopback — harmless) to test sudo -n access
    import shutil
    ip = shutil.which("ip") or "/sbin/ip"
    setup_cmd = promisc_sudoers_setup_command()
    # Check if sudo -n ip works by running a harmless read command
    import subprocess
    try:
        r = subprocess.run(
            ["sudo", "-n", ip, "link", "show", "lo"],
            capture_output=True, text=True, timeout=6,
        )
        sudo_ok = r.returncode == 0
    except Exception:
        sudo_ok = False
    return {
        "sudo_ip_available": sudo_ok,
        "ip_bin": ip,
        "setup_once_command": setup_cmd,
        "sudoers_drop_in": "/etc/sudoers.d/nids_promisc",
    }


@router.get("/interface/{interface_name}/promisc")
async def get_promiscuous_state(interface_name: str):
    """Return whether promiscuous mode is active on this interface."""
    try:
        active = is_interface_promiscuous(interface_name)
        nm = get_network_manager()
        st = nm.get_promiscuous_status(interface_name)
        return {
            "interface": interface_name,
            "promiscuous_active": active,
            "managed_by_nids": st.get("managed_by_nids", False),
            "last_error": st.get("last_error"),
        }
    except Exception as e:
        logger.error(f"Error reading promisc state: {e}")
        raise HTTPException(status_code=500, detail="Failed to read promiscuous state")


@router.post("/interface/{interface_name}/promisc")
async def set_promiscuous_state(interface_name: str, body: PromiscuousRequest):
    """
    Manually set promiscuous mode.
    Tries direct ip link, then sudo -n ip link (needs sudoers drop-in).
    """
    ok, err = set_interface_promiscuous(interface_name, body.enabled)
    if not ok:
        raise HTTPException(
            status_code=400,
            detail=err or "Could not change promiscuous mode. Run the one-time setup from the dashboard.",
        )
    return {
        "interface": interface_name,
        "promiscuous_active": is_interface_promiscuous(interface_name),
        "enabled": body.enabled,
    }

@router.get("/interface/{interface_name}/stats")
async def get_interface_stats(interface_name: str):
    """Get detailed statistics for a network interface"""
    try:
        network_manager = get_network_manager()
        stats = network_manager.get_interface_stats(interface_name)
        
        if not stats:
            raise HTTPException(status_code=404, detail=f"Interface {interface_name} not found")
        
        return stats
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting interface stats: {e}")
        raise HTTPException(status_code=500, detail="Failed to get interface stats")

@router.get("/monitoring/status")
async def get_monitoring_status():
    """Get current monitoring status"""
    try:
        analyzer = get_real_time_analyzer()
        status = analyzer.get_analysis_status()
        network_manager = get_network_manager()
        iface_name = status.get("monitoring_interface")
        pm = network_manager.get_promiscuous_status(iface_name)
        status["promiscuous"] = {
            "active": pm["promiscuous_active"],
            "managed_by_nids": pm["managed_by_nids"],
            "last_error": pm.get("last_error"),
            "interface": pm.get("interface"),
        }
        return status

    except Exception as e:
        logger.error(f"Error getting monitoring status: {e}")
        raise HTTPException(status_code=500, detail="Failed to get monitoring status")


@router.get("/sensor/health")
async def get_sensor_health():
    """Sensor health/resource view: CPU, memory, process status, dropped packet counters."""
    try:
        analyzer = get_real_time_analyzer()
        iface_name = _monitor_iface_name()
        cpu_percent = psutil.cpu_percent(interval=0.15)
        mem = psutil.virtual_memory()
        proc = psutil.Process()
        uptime_seconds = max(0.0, (datetime.now() - datetime.fromtimestamp(proc.create_time())).total_seconds())
        drop_stats = analyzer._get_drop_stats(iface_name)  # internal helper
        return {
            "sensor_running": analyzer.is_running,
            "monitoring_interface": iface_name,
            "cpu_percent": round(cpu_percent, 2),
            "memory_percent": round(mem.percent, 2),
            "process_rss_mb": round(proc.memory_info().rss / (1024 * 1024), 2),
            "threads": proc.num_threads(),
            "uptime_seconds": int(uptime_seconds),
            "dropped_packets": drop_stats,
        }
    except Exception as e:
        logger.error(f"Error getting sensor health: {e}")
        raise HTTPException(status_code=500, detail="Failed to get sensor health")


@router.get("/topology")
async def get_network_topology():
    """
    Build a topology snapshot from active interface + discovered hosts.
    Nodes/edges impacted by recent attack/suspicious alerts are highlighted.
    """
    try:
        detector = get_network_detector()
        service = get_memory_service()
        iface_name = _monitor_iface_name()
        interfaces = detector.get_all_interfaces()
        monitor_iface = None
        if iface_name:
            for i in interfaces:
                if i.name == iface_name:
                    monitor_iface = i
                    break
        if monitor_iface is None and interfaces:
            monitor_iface = interfaces[0]

        nodes: list[dict] = []
        edges: list[dict] = []
        impacted_ips: set[str] = set()
        impacted_edges: set[tuple[str, str]] = set()
        edge_counts: Dict[tuple[str, str], int] = {}

        recent_alerts = service.query_alerts(limit=400, offset=0)
        for a in recent_alerts:
            if a.classification in ("attack", "suspicious"):
                impacted_ips.add(a.source_ip)
                impacted_ips.add(a.destination_ip)
                impacted_edges.add((a.source_ip, a.destination_ip))
            k = (a.source_ip, a.destination_ip)
            edge_counts[k] = edge_counts.get(k, 0) + 1

        monitor_ip = monitor_iface.ip_address if monitor_iface else "0.0.0.0"
        monitor_name = monitor_iface.name if monitor_iface else "sensor"
        nodes.append({
            "id": monitor_ip,
            "label": f"Sensor {monitor_name}",
            "ip": monitor_ip,
            "type": "sensor",
            "affected": monitor_ip in impacted_ips,
        })

        # 1) Build topology from established live flows (primary source)
        analyzer = get_real_time_analyzer()
        live_flows = analyzer.get_active_flows()
        for f in live_flows:
            src = str(f.source_ip)
            dst = str(f.destination_ip)
            if src and src != "0.0.0.0":
                impacted_ips.add(src) if (src, dst) in impacted_edges else None
            if dst and dst != "0.0.0.0":
                impacted_ips.add(dst) if (src, dst) in impacted_edges else None
            k = (src, dst)
            edge_counts[k] = edge_counts.get(k, 0) + int(max(1, f.packets_sent + f.packets_received))

        discovered_hosts = []
        if monitor_iface and monitor_iface.ip_address:
            ip = monitor_iface.ip_address
            parts = ip.split(".")
            if len(parts) == 4:
                target_range = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
                discovered_hosts = detector.scan_network(monitor_iface.name, target_range)

        seen_ips = {monitor_ip}
        for src, dst in edge_counts.keys():
            for host_ip in (src, dst):
                if not host_ip or host_ip in seen_ips:
                    continue
                seen_ips.add(host_ip)
                nodes.append(
                    {
                        "id": host_ip,
                        "label": "Observed Host",
                        "ip": host_ip,
                        "type": "host",
                        "affected": host_ip in impacted_ips,
                        "open_ports": [],
                    }
                )

        for host in discovered_hosts[:128]:
            host_ip = str(host.get("ip", "")).strip()
            if not host_ip or host_ip in seen_ips:
                continue
            seen_ips.add(host_ip)
            nodes.append({
                "id": host_ip,
                "label": host.get("hostname") or host.get("vendor") or "Host",
                "ip": host_ip,
                "type": "host",
                "affected": host_ip in impacted_ips,
                "open_ports": host.get("open_ports", []),
            })
            edge_counts[(monitor_ip, host_ip)] = edge_counts.get((monitor_ip, host_ip), 0) + 1

        for (src, dst), weight in edge_counts.items():
            edges.append(
                {
                    "source": src,
                    "target": dst,
                    "weight": int(weight),
                    "affected": (src, dst) in impacted_edges or (dst, src) in impacted_edges,
                }
            )

        return {
            "sensor_interface": monitor_iface.name if monitor_iface else None,
            "sensor_ip": monitor_ip,
            "nodes": nodes,
            "edges": edges,
            "affected_ips": sorted(list(impacted_ips)),
            "alerts_considered": len(recent_alerts),
            "flows_considered": len(live_flows),
            "map_basis": "active connection flows + alerts + local subnet enrichment",
        }
    except Exception as e:
        logger.error(f"Error building topology: {e}")
        raise HTTPException(status_code=500, detail="Failed to build topology")


@router.get("/topology/node/{node_ip}")
async def get_topology_node_details(node_ip: str):
    """Detailed node drill-down: related alerts, peers, and flow summary."""
    try:
        service = get_memory_service()
        analyzer = get_real_time_analyzer()
        recent_alerts = service.query_alerts(limit=800, offset=0)
        related_alerts = [
            a for a in recent_alerts if a.source_ip == node_ip or a.destination_ip == node_ip
        ][:100]

        flows = analyzer.get_active_flows()
        peers: Dict[str, int] = {}
        flow_count = 0
        bytes_total = 0
        for f in flows:
            if f.source_ip == node_ip:
                peers[f.destination_ip] = peers.get(f.destination_ip, 0) + 1
                flow_count += 1
                bytes_total += int(f.bytes_sent + f.bytes_received)
            elif f.destination_ip == node_ip:
                peers[f.source_ip] = peers.get(f.source_ip, 0) + 1
                flow_count += 1
                bytes_total += int(f.bytes_sent + f.bytes_received)

        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        class_counts = {"attack": 0, "suspicious": 0, "benign": 0}
        for a in related_alerts:
            severity_counts[a.severity] = severity_counts.get(a.severity, 0) + 1
            class_counts[a.classification] = class_counts.get(a.classification, 0) + 1

        return {
            "node_ip": node_ip,
            "flow_count": flow_count,
            "bytes_total": bytes_total,
            "top_peers": [
                {"ip": ip, "connections": cnt}
                for ip, cnt in sorted(peers.items(), key=lambda x: x[1], reverse=True)[:15]
            ],
            "alert_summary": {
                "total": len(related_alerts),
                "severity": severity_counts,
                "classification": class_counts,
            },
            "recent_alerts": [
                {
                    "id": a.id,
                    "timestamp": a.timestamp,
                    "source_ip": a.source_ip,
                    "destination_ip": a.destination_ip,
                    "classification": a.classification,
                    "severity": a.severity,
                    "reason": a.reason,
                    "status": a.status,
                }
                for a in related_alerts[:30]
            ],
        }
    except Exception as e:
        logger.error(f"Error building node details: {e}")
        raise HTTPException(status_code=500, detail="Failed to build node details")


@router.get("/topology/blast-radius")
async def get_blast_radius():
    """Group affected hosts by subnet to show attack blast radius."""
    try:
        service = get_memory_service()
        recent_alerts = service.query_alerts(limit=1000, offset=0)
        impacted = [a for a in recent_alerts if a.classification in ("attack", "suspicious")]
        buckets: Dict[str, Dict[str, object]] = {}

        def _bucket_for(ip: str) -> str:
            try:
                net = ip_network(f"{ip}/24", strict=False)
                return str(net)
            except Exception:
                return "unknown"

        for a in impacted:
            for ip in (a.source_ip, a.destination_ip):
                b = _bucket_for(ip)
                if b not in buckets:
                    buckets[b] = {
                        "subnet": b,
                        "hosts": set(),
                        "alerts": 0,
                        "attack": 0,
                        "suspicious": 0,
                        "critical": 0,
                    }
                row = buckets[b]
                row["hosts"].add(ip)  # type: ignore[index]
                row["alerts"] = int(row["alerts"]) + 1  # type: ignore[index]
                if a.classification == "attack":
                    row["attack"] = int(row["attack"]) + 1  # type: ignore[index]
                if a.classification == "suspicious":
                    row["suspicious"] = int(row["suspicious"]) + 1  # type: ignore[index]
                if a.severity == "critical":
                    row["critical"] = int(row["critical"]) + 1  # type: ignore[index]

        grouped = []
        for _, row in buckets.items():
            hosts = row["hosts"]  # type: ignore[index]
            grouped.append(
                {
                    "subnet": row["subnet"],
                    "host_count": len(hosts),
                    "alerts": row["alerts"],
                    "attack": row["attack"],
                    "suspicious": row["suspicious"],
                    "critical": row["critical"],
                    "hosts": sorted(list(hosts))[:60],
                    "vlan": None,
                }
            )

        grouped.sort(key=lambda x: (x["critical"], x["alerts"]), reverse=True)
        return {"areas": grouped, "total_alerts": len(impacted)}
    except Exception as e:
        logger.error(f"Error computing blast radius: {e}")
        raise HTTPException(status_code=500, detail="Failed to compute blast radius")


@router.get("/capture/pcap/files")
async def list_pcap_files():
    """List saved forensic pcap files."""
    try:
        PCAPS_DIR.mkdir(parents=True, exist_ok=True)
        files = []
        for p in sorted(PCAPS_DIR.glob("*.pcap"), key=lambda x: x.stat().st_mtime, reverse=True):
            st = p.stat()
            files.append(
                {
                    "filename": p.name,
                    "size_bytes": st.st_size,
                    "modified_at": datetime.fromtimestamp(st.st_mtime).isoformat(),
                }
            )
        return {"files": files}
    except Exception as e:
        logger.error(f"Error listing pcap files: {e}")
        raise HTTPException(status_code=500, detail="Failed to list pcap files")


@router.get("/capture/pcap/latest")
async def download_latest_pcap():
    """Download the latest pcap file captured by live analyzer."""
    try:
        analyzer = get_real_time_analyzer()
        info = analyzer.get_capture_artifact_info()
        if info.get("available") and info.get("path"):
            path = Path(str(info["path"]))
            if path.exists() and path.is_file():
                return FileResponse(path=str(path), filename=path.name, media_type="application/vnd.tcpdump.pcap")

        PCAPS_DIR.mkdir(parents=True, exist_ok=True)
        files = sorted(PCAPS_DIR.glob("*.pcap"), key=lambda x: x.stat().st_mtime, reverse=True)
        if not files:
            raise HTTPException(status_code=404, detail="no pcap capture available yet")
        latest = files[0]
        return FileResponse(path=str(latest), filename=latest.name, media_type="application/vnd.tcpdump.pcap")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error downloading latest pcap: {e}")
        raise HTTPException(status_code=500, detail="Failed to download pcap")


@router.get("/capture/pcap/download/{filename}")
async def download_named_pcap(filename: str):
    """Download a specific pcap file by filename."""
    try:
        path = (PCAPS_DIR / filename).resolve()
        if path.parent != PCAPS_DIR.resolve() or not path.exists() or not path.is_file():
            raise HTTPException(status_code=404, detail="pcap file not found")
        return FileResponse(path=str(path), filename=path.name, media_type="application/vnd.tcpdump.pcap")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error downloading pcap file: {e}")
        raise HTTPException(status_code=500, detail="Failed to download pcap file")

@router.post("/alerts/resolve")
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

@router.get("/alerts/recent", response_model=List[AlertResponse])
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

@router.get("/alerts/{alert_id}")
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

@router.post("/scan/port")
async def scan_ports(request: PortScanRequest, background_tasks: BackgroundTasks):
    """Perform port scanning on target"""
    try:
        # This would integrate with the existing network scanner
        from ..core.network_scanner import NetworkScanner
        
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

@router.get("/capture/permission")
async def check_capture_permission():
    """
    Check whether the backend process has the raw-socket privilege
    (CAP_NET_RAW) needed to capture packets.
    """
    has_perm = _has_raw_socket()
    py = _python_exe()
    return {
        "has_permission": has_perm,
        "python_exe": py,
        "setup_once_command": _setup_once_command(),
        "sudoers_line": _sudoers_line(),
        "message": (
            "Ready — raw socket available."
            if has_perm
            else "CAP_NET_RAW not available. Use the 'Grant Permission' button or run the setup command once."
        ),
    }


@router.post("/capture/grant")
async def grant_capture_permission():
    """
    Attempt to grant CAP_NET_RAW to the current Python interpreter via
    'sudo -n setcap' (non-interactive).  Succeeds only when the sudoers
    drop-in file has already been installed.  Returns instructions if it
    cannot run without a password.
    """
    import time, json, pwd as _pwd

    # #region agent log
    _log_path = "/mnt/IBRAHIM/nids/.cursor/debug-b7f488.log"
    def _dbg(msg, data, hyp=""):
        entry = json.dumps({"sessionId":"b7f488","hypothesisId":hyp,"location":"network_routes.py:grant","message":msg,"data":data,"timestamp":int(time.time()*1000)})
        try:
            with open(_log_path, "a") as _f: _f.write(entry + "\n")
        except Exception: pass
    # #endregion

    py = _python_exe()
    setcap = _setcap_bin()
    cur_user = _current_user()
    has_perm = _has_raw_socket()

    # #region agent log
    raw_exe = sys.executable or "/usr/bin/python3"
    real_exe = os.path.realpath(raw_exe)
    _dbg("grant_entry_postfix", {"py_passed_to_setcap": py, "raw_exe": raw_exe, "real_exe": real_exe, "py_is_symlink": os.path.islink(raw_exe), "real_is_symlink": os.path.islink(real_exe), "setcap": setcap, "cur_user": cur_user}, "G")
    # #endregion

    # Check sudoers drop-in content if readable
    sudoers_content = None
    try:
        with open("/etc/sudoers.d/nids_capture") as _sf:
            sudoers_content = _sf.read()
    except Exception as _se:
        sudoers_content = f"<unreadable: {_se}>"

    # #region agent log
    _dbg("sudoers_file", {"content": sudoers_content, "expected_line": _sudoers_line()}, "A,D")
    # #endregion

    if has_perm:
        return {"success": True, "already_granted": True, "message": "Permission already granted."}

    cmd = ["sudo", "-n", setcap, "cap_net_raw,cap_net_admin=eip", py]

    # #region agent log
    _dbg("before_subprocess", {"cmd": cmd}, "E")
    # #endregion

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=10,
        )

        # #region agent log
        _dbg("subprocess_result", {"returncode": result.returncode, "stdout": result.stdout.strip(), "stderr": result.stderr.strip()}, "A,B,C,D,E")
        # #endregion

        if result.returncode == 0:
            granted = _has_raw_socket()
            return {
                "success": granted,
                "already_granted": False,
                "message": "Permission granted. You can now start capture." if granted
                           else "setcap ran but raw socket still unavailable — try restarting the backend.",
                "needs_restart": not granted,
            }
        else:
            stderr_hint = result.stderr.strip()
            return {
                "success": False,
                "already_granted": False,
                "needs_sudoers": True,
                "message": (
                    "sudo -n setcap failed — sudoers rule missing or needs updating. "
                    "Re-run the setup command below (it overwrites any old rule), then click Grant again."
                ),
                "setup_once_command": _setup_once_command(),
                "sudoers_line": _sudoers_line(),
                "stderr": stderr_hint,
            }
    except FileNotFoundError:
        # #region agent log
        _dbg("exception_filenotfound", {"cmd": cmd}, "C")
        # #endregion
        return {
            "success": False,
            "already_granted": False,
            "needs_sudoers": True,
            "message": "sudo or setcap not found on this system.",
            "setup_once_command": _setup_once_command(),
        }
    except subprocess.TimeoutExpired:
        # #region agent log
        _dbg("exception_timeout", {}, "B")
        # #endregion
        return {
            "success": False,
            "already_granted": False,
            "needs_sudoers": True,
            "message": "setcap command timed out (password prompt?). Configure sudoers NOPASSWD first.",
            "setup_once_command": _setup_once_command(),
        }
    except Exception as e:
        logger.error(f"grant_capture_permission error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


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
