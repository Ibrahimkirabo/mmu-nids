#!/usr/bin/env python3
"""
Test script to validate PostgreSQL database integration.
Tests alert storage, retrieval, and persistence functionality.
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

def test_database_persistence(token: str) -> None:
    """Test that alerts are persisted in database."""
    print("\n💾 Testing Database Persistence")
    print("=" * 50)
    
    headers = {"Authorization": f"Bearer {token}"}
    
    # Create an alert
    sample_data = {
        "packet_size": 120,
        "dst_port": 22,
        "syn_flag": 1,
        "failed_logins": 5,
        "connection_rate": 200
    }
    
    print("Creating alert...")
    response = requests.post(
        f"{BASE_URL}/api/traffic/analyze",
        headers=headers,
        json=sample_data
    )
    
    if response.status_code == 200:
        alert = response.json()
        if alert:
            alert_id = alert["id"]
            print(f"✅ Alert created: ID {alert_id}")
            
            # Retrieve alert from database
            print(f"Retrieving alert {alert_id}...")
            get_response = requests.get(f"{BASE_URL}/api/alerts/{alert_id}", headers=headers)
            
            if get_response.status_code == 200:
                retrieved_alert = get_response.json()
                print(f"✅ Alert retrieved: {retrieved_alert['id']} - {retrieved_alert['classification']}")
                
                # Verify data integrity
                if (retrieved_alert["id"] == alert["id"] and 
                    retrieved_alert["source_ip"] == alert["source_ip"] and
                    retrieved_alert["destination_ip"] == alert["destination_ip"]):
                    print("✅ Data integrity verified")
                else:
                    print("❌ Data integrity check failed")
            else:
                print(f"❌ Failed to retrieve alert: {get_response.status_code}")
        else:
            print("❌ Alert was deduplicated")
    else:
        print(f"❌ Failed to create alert: {response.status_code}")

def test_alert_storage_and_retrieval(token: str) -> None:
    """Test multiple alert storage and retrieval."""
    print("\n📊 Testing Alert Storage and Retrieval")
    print("=" * 50)
    
    headers = {"Authorization": f"Bearer {token}"}
    
    # Create multiple alerts
    test_samples = [
        {"packet_size": 100, "dst_port": 80, "syn_flag": 0, "failed_logins": 0, "connection_rate": 25},
        {"packet_size": 150, "dst_port": 443, "syn_flag": 0, "failed_logins": 0, "connection_rate": 35},
        {"packet_size": 80, "dst_port": 22, "syn_flag": 1, "failed_logins": 3, "connection_rate": 150},
    ]
    
    created_alerts = []
    
    for i, sample in enumerate(test_samples):
        response = requests.post(
            f"{BASE_URL}/api/traffic/analyze",
            headers=headers,
            json=sample
        )
        
        if response.status_code == 200:
            alert = response.json()
            if alert:
                created_alerts.append(alert)
                print(f"✅ Alert {i+1}: ID {alert['id']} - {alert['classification']}")
        
        time.sleep(0.1)
    
    # Retrieve all alerts
    print(f"\nRetrieving {len(created_alerts)} alerts from database...")
    alerts_response = requests.get(f"{BASE_URL}/api/alerts", headers=headers)
    
    if alerts_response.status_code == 200:
        all_alerts = alerts_response.json()
        print(f"✅ Retrieved {len(all_alerts)} alerts from database")
        
        # Verify our alerts are in the list
        our_alerts = [a for a in all_alerts if a["id"] in [ca["id"] for ca in created_alerts]]
        print(f"✅ Found {len(our_alerts)} of our created alerts in database")
        
        # Show alert details
        for alert in our_alerts[:3]:
            print(f"  📋 Alert {alert['id']}: {alert['source_ip']} → {alert['destination_ip']} ({alert['severity']})")
    else:
        print(f"❌ Failed to retrieve alerts: {alerts_response.status_code}")

def test_incident_persistence(token: str) -> None:
    """Test incident storage and retrieval."""
    print("\n🔗 Testing Incident Persistence")
    print("=" * 50)
    
    headers = {"Authorization": f"Bearer {token}"}
    
    # Create correlated alerts from same source
    source_ip = "192.168.200.100"
    attack_samples = [
        {"packet_size": 90, "dst_port": 22, "syn_flag": 1, "failed_logins": 2, "connection_rate": 120},
        {"packet_size": 110, "dst_port": 23, "syn_flag": 1, "failed_logins": 3, "connection_rate": 140},
        {"packet_size": 100, "dst_port": 445, "syn_flag": 1, "failed_logins": 4, "connection_rate": 160},
    ]
    
    print(f"Creating 3 correlated alerts from {source_ip}...")
    created_alerts = []
    
    for i, sample in enumerate(attack_samples):
        response = requests.post(
            f"{BASE_URL}/api/traffic/analyze",
            headers=headers,
            json=sample
        )
        
        if response.status_code == 200:
            alert = response.json()
            if alert:
                created_alerts.append(alert)
                print(f"  ✅ Alert {i+1}: ID {alert['id']} - Incident: {alert.get('incident_id', 'None')}")
        
        time.sleep(0.2)
    
    # Check incidents
    print("\nChecking incidents in database...")
    incidents_response = requests.get(f"{BASE_URL}/api/incidents", headers=headers)
    
    if incidents_response.status_code == 200:
        incidents = incidents_response.json()
        print(f"✅ Found {len(incidents)} incidents in database")
        
        for incident in incidents:
            print(f"  📋 Incident {incident['id']}:")
            print(f"     Source: {incident['source_ip']}")
            print(f"     Alerts: {incident['alert_count']}")
            print(f"     Status: {incident['status']}")
            
            # Test incident retrieval
            detail_response = requests.get(f"{BASE_URL}/api/incidents/{incident['id']}", headers=headers)
            if detail_response.status_code == 200:
                detail = detail_response.json()
                print(f"     ✅ Detail retrieval successful")
            else:
                print(f"     ❌ Detail retrieval failed")
    else:
        print(f"❌ Failed to get incidents: {incidents_response.status_code}")

def test_metrics_persistence(token: str) -> None:
    """Test metrics from database."""
    print("\n📈 Testing Database Metrics")
    print("=" * 50)
    
    headers = {"Authorization": f"Bearer {token}"}
    
    response = requests.get(f"{BASE_URL}/api/metrics", headers=headers)
    
    if response.status_code == 200:
        metrics = response.json()
        print("Database Metrics:")
        for key, value in metrics.items():
            print(f"  {key}: {value}")
        
        # Verify database-specific metrics
        if "total_alerts" in metrics and metrics["total_alerts"] > 0:
            print("✅ Database metrics working correctly")
        else:
            print("⚠️ No alerts found in database")
    else:
        print(f"❌ Failed to get metrics: {response.status_code}")

def test_status_updates(token: str) -> None:
    """Test alert status updates in database."""
    print("\n🔄 Testing Status Updates")
    print("=" * 50)
    
    headers = {"Authorization": f"Bearer {token}"}
    
    # Create an alert
    sample_data = {
        "packet_size": 130,
        "dst_port": 3389,
        "syn_flag": 1,
        "failed_logins": 6,
        "connection_rate": 180
    }
    
    response = requests.post(
        f"{BASE_URL}/api/traffic/analyze",
        headers=headers,
        json=sample_data
    )
    
    if response.status_code == 200:
        alert = response.json()
        if alert:
            alert_id = alert["id"]
            print(f"Created alert {alert_id} with status: {alert['status']}")
            
            # Update status
            update_data = {"status": "investigating"}
            update_response = requests.patch(
                f"{BASE_URL}/api/alerts/{alert_id}/status",
                headers=headers,
                json=update_data
            )
            
            if update_response.status_code == 200:
                print("✅ Status updated successfully")
                
                # Verify update
                get_response = requests.get(f"{BASE_URL}/api/alerts/{alert_id}", headers=headers)
                if get_response.status_code == 200:
                    updated_alert = get_response.json()
                    print(f"✅ New status: {updated_alert['status']}")
                else:
                    print("❌ Failed to verify status update")
            else:
                print(f"❌ Failed to update status: {update_response.status_code}")
    else:
        print("❌ Failed to create alert for status test")

def main():
    """Run database integration tests."""
    print("🚀 PostgreSQL Database Integration Test")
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
        test_database_persistence(token)
        test_alert_storage_and_retrieval(token)
        test_incident_persistence(token)
        test_metrics_persistence(token)
        test_status_updates(token)
        
        print("\n🎉 Database Integration Tests Completed!")
        
    except Exception as e:
        print(f"❌ Test failed: {e}")

if __name__ == "__main__":
    main()
