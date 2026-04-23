#!/usr/bin/env python3
"""
Test script to validate Suricata eve.json ingestion pipeline.
This simulates the workflow described in the MILESTONES.md document.
"""

import json
import requests
import time
from pathlib import Path

# Configuration
BASE_URL = "http://localhost:8080"
USERNAME = "admin"
PASSWORD = "admin123"

def get_auth_token():
    """Authenticate and get JWT token."""
    print("🔐 Authenticating...")
    response = requests.post(
        f"{BASE_URL}/api/auth/login",
        data={"username": USERNAME, "password": PASSWORD}
    )
    if response.status_code == 200:
        token = response.json()["access_token"]
        print("✅ Authentication successful")
        return token
    else:
        print(f"❌ Authentication failed: {response.text}")
        return None

def test_suricata_ingestion(token):
    """Test Suricata eve.json ingestion."""
    print("\n📡 Testing Suricata eve.json ingestion...")
    
    # Load sample eve.json data
    eve_file = Path("data/sample_eve.json")
    if not eve_file.exists():
        print(f"❌ Sample file not found: {eve_file}")
        return False
    
    with open(eve_file) as f:
        eve_data = json.load(f)
    
    # Send to ingestion endpoint
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json"
    }
    
    response = requests.post(
        f"{BASE_URL}/api/suricata/eve/ingest",
        headers=headers,
        json=eve_data
    )
    
    if response.status_code == 200:
        result = response.json()
        print(f"✅ Ingestion successful: {result}")
        return True
    else:
        print(f"❌ Ingestion failed: {response.text}")
        return False

def check_alerts(token):
    """Check generated alerts."""
    print("\n🔍 Checking generated alerts...")
    
    headers = {"Authorization": f"Bearer {token}"}
    response = requests.get(f"{BASE_URL}/api/alerts", headers=headers)
    
    if response.status_code == 200:
        alerts = response.json()
        print(f"✅ Retrieved {len(alerts)} alerts")
        
        # Show first few alerts
        for i, alert in enumerate(alerts[:3]):
            print(f"\nAlert {alert['id']}:")
            print(f"  Source: {alert['source_ip']} → {alert['destination_ip']}")
            print(f"  Classification: {alert['classification']} ({alert['severity']})")
            print(f"  Confidence: {alert['confidence']}")
            print(f"  Reason: {alert['reason']}")
        
        return True
    else:
        print(f"❌ Failed to retrieve alerts: {response.text}")
        return False

def check_metrics(token):
    """Check system metrics."""
    print("\n📊 Checking system metrics...")
    
    headers = {"Authorization": f"Bearer {token}"}
    response = requests.get(f"{BASE_URL}/api/metrics", headers=headers)
    
    if response.status_code == 200:
        metrics = response.json()
        print("✅ System metrics:")
        for key, value in metrics.items():
            print(f"  {key}: {value}")
        return True
    else:
        print(f"❌ Failed to retrieve metrics: {response.text}")
        return False

def main():
    """Run the test suite."""
    print("🚀 Starting Suricata Integration Test")
    print("=" * 50)
    
    # Get authentication token
    token = get_auth_token()
    if not token:
        return
    
    # Test ingestion pipeline
    if test_suricata_ingestion(token):
        # Wait a moment for processing
        time.sleep(1)
        
        # Check results
        check_alerts(token)
        check_metrics(token)
    
    print("\n🏁 Test completed")

if __name__ == "__main__":
    main()
