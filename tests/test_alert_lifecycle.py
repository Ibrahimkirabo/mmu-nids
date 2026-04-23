#!/usr/bin/env python3
"""
Test script to validate Alert Lifecycle Management functionality.
Tests deduplication, correlation, incident grouping, and severity scoring.
"""

import requests
import json
import time
from typing import Dict, List

# Configuration
BASE_URL = "http://localhost:8080"
USERNAME = "admin"
PASSWORD = "admin123"

def get_auth_token() -> str:
    """Authenticate and get JWT token."""
    response = requests.post(
        f"{BASE_URL}/api/auth/login",
        data={"username": USERNAME, "password": PASSWORD}
    )
    return response.json()["access_token"]

def test_deduplication(token: str) -> None:
    """Test alert deduplication functionality."""
    print("\n🔄 Testing Alert Deduplication")
    print("=" * 50)
    
    headers = {"Authorization": f"Bearer {token}"}
    
    # Send identical alerts rapidly (should be deduplicated)
    sample_data = {
        "packet_size": 100,
        "dst_port": 22,
        "syn_flag": 1,
        "failed_logins": 5,
        "connection_rate": 200
    }
    
    print("Sending 5 identical SSH scan alerts rapidly...")
    alerts_sent = 0
    alerts_received = []
    
    for i in range(5):
        response = requests.post(
            f"{BASE_URL}/api/traffic/analyze",
            headers=headers,
            json=sample_data
        )
        
        if response.status_code == 200:
            alert = response.json()
            if alert:  # Alert not deduplicated
                alerts_received.append(alert)
                print(f"  ✅ Alert {i+1}: ID {alert['id']} - {alert['classification']}")
                alerts_sent += 1
            else:
                print(f"  🚫 Alert {i+1}: Deduplicated (suppressed)")
        else:
            print(f"  ❌ Alert {i+1}: Error {response.status_code}")
        
        time.sleep(0.1)  # Small delay
    
    print(f"\nDeduplication Results: {len(alerts_received)}/{5} alerts passed through")
    
    # Wait for deduplication window to expire
    print("Waiting 2 seconds for deduplication window to expire...")
    time.sleep(2)
    
    # Send same alert again (should pass through)
    print("Sending same alert after deduplication window expired...")
    response = requests.post(
        f"{BASE_URL}/api/traffic/analyze",
        headers=headers,
        json=sample_data
    )
    
    if response.status_code == 200 and response.json():
        print("  ✅ Alert passed through after window expiry")
    else:
        print("  ❌ Alert still deduplicated")

def test_correlation(token: str) -> None:
    """Test alert correlation and incident grouping."""
    print("\n🔗 Testing Alert Correlation")
    print("=" * 50)
    
    headers = {"Authorization": f"Bearer {token}"}
    
    # Send multiple alerts from same source IP (should correlate)
    source_ip = "192.168.100.50"
    attack_samples = [
        {"packet_size": 80, "dst_port": 22, "syn_flag": 1, "failed_logins": 3, "connection_rate": 150},
        {"packet_size": 120, "dst_port": 23, "syn_flag": 1, "failed_logins": 2, "connection_rate": 180},
        {"packet_size": 100, "dst_port": 445, "syn_flag": 1, "failed_logins": 4, "connection_rate": 200},
    ]
    
    print(f"Sending 3 attack alerts from {source_ip}...")
    generated_alerts = []
    
    for i, sample in enumerate(attack_samples):
        response = requests.post(
            f"{BASE_URL}/api/traffic/analyze",
            headers=headers,
            json=sample
        )
        
        if response.status_code == 200:
            alert = response.json()
            if alert:
                generated_alerts.append(alert)
                print(f"  ✅ Alert {i+1}: ID {alert['id']} - Incident: {alert.get('incident_id', 'None')}")
        
        time.sleep(0.5)
    
    # Check incidents
    print("\nChecking incidents...")
    incidents_response = requests.get(f"{BASE_URL}/api/incidents", headers=headers)
    
    if incidents_response.status_code == 200:
        incidents = incidents_response.json()
        print(f"Found {len(incidents)} incidents:")
        
        for incident in incidents:
            print(f"  📋 Incident {incident['id']}:")
            print(f"     Source: {incident['source_ip']}")
            print(f"     Alerts: {incident['alert_count']}")
            print(f"     Severity: {incident['severity_score']:.2f}")
            print(f"     Attack Types: {', '.join(incident['attack_types'])}")
            print(f"     Status: {incident['status']}")

def test_severity_scoring(token: str) -> None:
    """Test composite severity scoring."""
    print("\n📊 Testing Severity Scoring")
    print("=" * 50)
    
    headers = {"Authorization": f"Bearer {token}"}
    
    # Test different attack patterns
    test_cases = [
        {"name": "Low Risk SSH", "sample": {"packet_size": 80, "dst_port": 22, "syn_flag": 0, "failed_logins": 0, "connection_rate": 20}},
        {"name": "Medium Risk SSH", "sample": {"packet_size": 100, "dst_port": 22, "syn_flag": 1, "failed_logins": 2, "connection_rate": 100}},
        {"name": "High Risk SSH", "sample": {"packet_size": 120, "dst_port": 22, "syn_flag": 1, "failed_logins": 8, "connection_rate": 300}},
        {"name": "Critical RDP", "sample": {"packet_size": 150, "dst_port": 3389, "syn_flag": 1, "failed_logins": 10, "connection_rate": 500}},
    ]
    
    for test_case in test_cases:
        response = requests.post(
            f"{BASE_URL}/api/traffic/analyze",
            headers=headers,
            json=test_case["sample"]
        )
        
        if response.status_code == 200:
            alert = response.json()
            if alert:
                print(f"  ✅ {test_case['name']}: {alert['severity']} ({alert['confidence']:.3f})")
                print(f"     Reason: {alert['reason']}")

def test_incident_resolution(token: str) -> None:
    """Test incident resolution functionality."""
    print("\n🔧 Testing Incident Resolution")
    print("=" * 50)
    
    headers = {"Authorization": f"Bearer {token}"}
    
    # Get current incidents
    incidents_response = requests.get(f"{BASE_URL}/api/incidents", headers=headers)
    
    if incidents_response.status_code == 200:
        incidents = incidents_response.json()
        
        if incidents:
            # Resolve the first incident
            incident_id = incidents[0]["id"]
            print(f"Resolving incident {incident_id}...")
            
            resolution_data = {"incident_id": incident_id, "resolution": "resolved"}
            response = requests.post(
                f"{BASE_URL}/api/incidents/resolve",
                headers=headers,
                json=resolution_data
            )
            
            if response.status_code == 200:
                print("  ✅ Incident resolved successfully")
                
                # Verify resolution
                incident_response = requests.get(f"{BASE_URL}/api/incidents/{incident_id}", headers=headers)
                if incident_response.status_code == 200:
                    incident = incident_response.json()
                    print(f"  📋 Status: {incident['status']}")
            else:
                print(f"  ❌ Failed to resolve incident: {response.text}")
        else:
            print("  ℹ️ No incidents to resolve")

def test_metrics(token: str) -> None:
    """Test enhanced metrics with lifecycle information."""
    print("\n📈 Testing Enhanced Metrics")
    print("=" * 50)
    
    headers = {"Authorization": f"Bearer {token}"}
    
    response = requests.get(f"{BASE_URL}/api/metrics", headers=headers)
    
    if response.status_code == 200:
        metrics = response.json()
        print("System Metrics:")
        for key, value in metrics.items():
            print(f"  {key}: {value}")
    else:
        print(f"❌ Failed to get metrics: {response.text}")

def main():
    """Run alert lifecycle management tests."""
    print("🚀 Alert Lifecycle Management Test")
    print("=" * 60)
    
    # Get authentication token
    try:
        token = get_auth_token()
        print("✅ Authentication successful")
    except Exception as e:
        print(f"❌ Authentication failed: {e}")
        return
    
    # Run tests
    try:
        test_deduplication(token)
        test_correlation(token)
        test_severity_scoring(token)
        test_incident_resolution(token)
        test_metrics(token)
        
        print("\n🎉 Alert Lifecycle Management Tests Completed!")
        
    except Exception as e:
        print(f"❌ Test failed: {e}")

if __name__ == "__main__":
    main()
