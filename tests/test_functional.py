#!/usr/bin/env python3
"""
Comprehensive NIDS Functional Testing Guide
Step-by-step testing of all system components.
"""

import requests
import json
import time
from typing import Dict, List

# Configuration
BASE_URL = "http://localhost:8080"
USERNAME = "admin"
PASSWORD = "admin123"

class NIDSTester:
    def __init__(self):
        self.token = None
        self.test_results = []
    
    def log_test(self, test_name: str, passed: bool, details: str = ""):
        """Log test result."""
        status = "✅ PASS" if passed else "❌ FAIL"
        self.test_results.append({
            "test": test_name,
            "status": status,
            "details": details
        })
        print(f"{status}: {test_name}")
        if details:
            print(f"    {details}")
    
    def authenticate(self) -> bool:
        """Test API authentication."""
        print("\n🔐 Step 1: Authentication Test")
        print("=" * 50)
        
        try:
            response = requests.post(
                f"{BASE_URL}/api/auth/login",
                data={"username": USERNAME, "password": PASSWORD}
            )
            
            if response.status_code == 200:
                data = response.json()
                self.token = data.get("access_token")
                if self.token:
                    self.log_test("JWT Authentication", True, f"Token received: {self.token[:20]}...")
                    return True
                else:
                    self.log_test("JWT Authentication", False, "No token in response")
                    return False
            else:
                self.log_test("JWT Authentication", False, f"Status: {response.status_code}")
                return False
                
        except Exception as e:
            self.log_test("JWT Authentication", False, f"Exception: {e}")
            return False
    
    def test_health_check(self) -> bool:
        """Test API health endpoint."""
        print("\n🏥 Step 2: Health Check")
        print("=" * 50)
        
        try:
            response = requests.get(f"{BASE_URL}/health")
            
            if response.status_code == 200:
                data = response.json()
                self.log_test("Health Check", True, f"Status: {data.get('status')}")
                return True
            else:
                self.log_test("Health Check", False, f"Status: {response.status_code}")
                return False
                
        except Exception as e:
            self.log_test("Health Check", False, f"Exception: {e}")
            return False
    
    def test_traffic_analysis(self) -> bool:
        """Test traffic analysis with ML detection."""
        print("\n🔍 Step 3: Traffic Analysis")
        print("=" * 50)
        
        if not self.token:
            self.log_test("Traffic Analysis", False, "No authentication token")
            return False
        
        headers = {"Authorization": f"Bearer {self.token}"}
        
        # Test cases
        test_cases = [
            {
                "name": "Benign HTTP Traffic",
                "sample": {
                    "packet_size": 120,
                    "dst_port": 80,
                    "syn_flag": 0,
                    "failed_logins": 0,
                    "connection_rate": 25
                },
                "expected_classification": "benign"
            },
            {
                "name": "Suspicious SSH Scan",
                "sample": {
                    "packet_size": 100,
                    "dst_port": 22,
                    "syn_flag": 1,
                    "failed_logins": 3,
                    "connection_rate": 150
                },
                "expected_classification": "suspicious"
            },
            {
                "name": "Attack Pattern",
                "sample": {
                    "packet_size": 80,
                    "dst_port": 22,
                    "syn_flag": 1,
                    "failed_logins": 8,
                    "connection_rate": 300
                },
                "expected_classification": "attack"
            }
        ]
        
        all_passed = True
        
        for i, test_case in enumerate(test_cases):
            try:
                response = requests.post(
                    f"{BASE_URL}/api/traffic/analyze",
                    headers=headers,
                    json=test_case["sample"]
                )
                
                if response.status_code == 200:
                    alert = response.json()
                    if alert:  # Alert not deduplicated
                        classification = alert.get("classification")
                        severity = alert.get("severity")
                        confidence = alert.get("confidence")
                        incident_id = alert.get("incident_id")
                        
                        # Check classification
                        if classification == test_case["expected_classification"]:
                            self.log_test(f"Traffic Analysis {i+1} - {test_case['name']}", 
                                          True, 
                                          f"Classification: {classification}, Severity: {severity}, Confidence: {confidence}")
                        else:
                            self.log_test(f"Traffic Analysis {i+1} - {test_case['name']}", 
                                          False, 
                                          f"Expected {test_case['expected_classification']}, got {classification}")
                            all_passed = False
                        
                        # Check incident correlation
                        if incident_id:
                            self.log_test(f"Incident Correlation {i+1}", True, f"Incident ID: {incident_id}")
                        else:
                            self.log_test(f"Incident Correlation {i+1}", False, "No incident created")
                    else:
                        self.log_test(f"Traffic Analysis {i+1} - {test_case['name']}", 
                                      True, "Alert deduplicated (expected for repeated patterns)")
                else:
                    self.log_test(f"Traffic Analysis {i+1} - {test_case['name']}", 
                                  False, f"HTTP {response.status_code}")
                    all_passed = False
                    
            except Exception as e:
                self.log_test(f"Traffic Analysis {i+1} - {test_case['name']}", False, f"Exception: {e}")
                all_passed = False
            
            time.sleep(0.5)  # Small delay between tests
        
        return all_passed
    
    def test_alert_management(self) -> bool:
        """Test alert CRUD operations."""
        print("\n📋 Step 4: Alert Management")
        print("=" * 50)
        
        if not self.token:
            self.log_test("Alert Management", False, "No authentication token")
            return False
        
        headers = {"Authorization": f"Bearer {self.token}"}
        
        try:
            # Get all alerts
            response = requests.get(f"{BASE_URL}/api/alerts", headers=headers)
            
            if response.status_code == 200:
                alerts = response.json()
                self.log_test("Get All Alerts", True, f"Retrieved {len(alerts)} alerts")
                
                if alerts:
                    # Test getting specific alert
                    alert_id = alerts[0]["id"]
                    response = requests.get(f"{BASE_URL}/api/alerts/{alert_id}", headers=headers)
                    
                    if response.status_code == 200:
                        alert = response.json()
                        self.log_test("Get Specific Alert", True, f"Alert {alert_id}: {alert['classification']}")
                        
                        # Test status update
                        update_data = {"status": "investigating"}
                        response = requests.patch(
                            f"{BASE_URL}/api/alerts/{alert_id}/status",
                            headers=headers,
                            json=update_data
                        )
                        
                        if response.status_code == 200:
                            self.log_test("Update Alert Status", True, f"Updated to: {update_data['status']}")
                        else:
                            self.log_test("Update Alert Status", False, f"HTTP {response.status_code}")
                            return False
                    else:
                        self.log_test("Get Specific Alert", False, f"HTTP {response.status_code}")
                        return False
                else:
                    self.log_test("Alert Management", False, "No alerts found")
                    return False
            else:
                self.log_test("Get All Alerts", False, f"HTTP {response.status_code}")
                return False
                
        except Exception as e:
            self.log_test("Alert Management", False, f"Exception: {e}")
            return False
        
        return True
    
    def test_incident_management(self) -> bool:
        """Test incident management."""
        print("\n🔗 Step 5: Incident Management")
        print("=" * 50)
        
        if not self.token:
            self.log_test("Incident Management", False, "No authentication token")
            return False
        
        headers = {"Authorization": f"Bearer {self.token}"}
        
        try:
            # Get all incidents
            response = requests.get(f"{BASE_URL}/api/incidents", headers=headers)
            
            if response.status_code == 200:
                incidents = response.json()
                self.log_test("Get All Incidents", True, f"Retrieved {len(incidents)} incidents")
                
                if incidents:
                    # Test getting specific incident
                    incident_id = incidents[0]["id"]
                    response = requests.get(f"{BASE_URL}/api/incidents/{incident_id}", headers=headers)
                    
                    if response.status_code == 200:
                        incident = response.json()
                        self.log_test("Get Specific Incident", True, 
                                    f"Incident {incident_id}: {incident['alert_count']} alerts, Status: {incident['status']}")
                        
                        # Test incident resolution
                        if incident["status"] == "active":
                            resolve_data = {"incident_id": incident_id, "resolution": "resolved"}
                            response = requests.post(
                                f"{BASE_URL}/api/incidents/resolve",
                                headers=headers,
                                json=resolve_data
                            )
                            
                            if response.status_code == 200:
                                self.log_test("Resolve Incident", True, f"Resolved: {incident_id}")
                            else:
                                self.log_test("Resolve Incident", False, f"HTTP {response.status_code}")
                                return False
                    else:
                        self.log_test("Get Specific Incident", False, f"HTTP {response.status_code}")
                        return False
                else:
                    self.log_test("Incident Management", False, "No incidents found")
                    return False
            else:
                self.log_test("Get All Incidents", False, f"HTTP {response.status_code}")
                return False
                
        except Exception as e:
            self.log_test("Incident Management", False, f"Exception: {e}")
            return False
        
        return True
    
    def test_suricata_integration(self) -> bool:
        """Test Suricata eve.json ingestion."""
        print("\n📥 Step 6: Suricata Integration")
        print("=" * 50)
        
        if not self.token:
            self.log_test("Suricata Integration", False, "No authentication token")
            return False
        
        headers = {"Authorization": f"Bearer {self.token}"}
        
        # Sample Suricata event
        sample_events = {
            "events": [
                {
                    "timestamp": "2026-03-25T08:30:00.000000+0000",
                    "src_ip": "192.168.100.50",
                    "dest_ip": "10.10.1.100",
                    "dest_port": 22,
                    "proto": "TCP",
                    "tcp": {
                        "flags": {"SYN": True}
                    },
                    "alert": {
                        "signature_id": 2022275,
                        "signature": "ET SCAN Potential SSH Scan",
                        "category": "Attempted Information Leak",
                        "severity": 2
                    }
                },
                {
                    "timestamp": "2026-03-25T08:31:00.000000+0000",
                    "src_ip": "192.168.100.50",
                    "dest_ip": "10.10.1.101",
                    "dest_port": 445,
                    "proto": "TCP",
                    "tcp": {
                        "flags": {"SYN": True}
                    },
                    "alert": {
                        "signature_id": 2020495,
                        "signature": "ET POLICY SMB Possible NTLMSVEy",
                        "category": "Potential Corporate Privacy Violation",
                        "severity": 1
                    }
                }
            ],
            "default_packet_size": 100,
            "default_failed_logins": 2,
            "default_connection_rate": 150
        }
        
        try:
            response = requests.post(
                f"{BASE_URL}/api/suricata/eve/ingest",
                headers=headers,
                json=sample_events
            )
            
            if response.status_code == 200:
                result = response.json()
                events_seen = result.get("events_seen", 0)
                alerts_generated = result.get("alerts_generated", 0)
                
                self.log_test("Suricata Ingestion", True, 
                            f"Events: {events_seen}, Alerts: {alerts_generated}")
                
                if alerts_generated > 0:
                    return True
                else:
                    self.log_test("Suricata Alert Generation", False, "No alerts generated")
                    return False
            else:
                self.log_test("Suricata Ingestion", False, f"HTTP {response.status_code}")
                return False
                
        except Exception as e:
            self.log_test("Suricata Integration", False, f"Exception: {e}")
            return False
    
    def test_system_metrics(self) -> bool:
        """Test system metrics endpoint."""
        print("\n📊 Step 7: System Metrics")
        print("=" * 50)
        
        if not self.token:
            self.log_test("System Metrics", False, "No authentication token")
            return False
        
        headers = {"Authorization": f"Bearer {self.token}"}
        
        try:
            response = requests.get(f"{BASE_URL}/api/metrics", headers=headers)
            
            if response.status_code == 200:
                metrics = response.json()
                self.log_test("System Metrics", True, f"Total alerts: {metrics.get('total_alerts', 0)}")
                
                # Check for expected metrics
                expected_metrics = ["total_alerts", "attack_alerts", "suspicious_alerts", 
                                 "total_incidents", "active_incidents", "unique_patterns"]
                
                missing_metrics = [m for m in expected_metrics if m not in metrics]
                if missing_metrics:
                    self.log_test("Metrics Completeness", False, f"Missing: {missing_metrics}")
                    return False
                else:
                    self.log_test("Metrics Completeness", True, "All expected metrics present")
                    return True
            else:
                self.log_test("System Metrics", False, f"HTTP {response.status_code}")
                return False
                
        except Exception as e:
            self.log_test("System Metrics", False, f"Exception: {e}")
            return False
    
    def run_all_tests(self) -> bool:
        """Run all functional tests."""
        print("🚀 NIDS Functional Testing Suite")
        print("=" * 60)
        
        # Run tests in sequence
        tests = [
            ("Health Check", self.test_health_check),
            ("Authentication", self.authenticate),
            ("Traffic Analysis", self.test_traffic_analysis),
            ("Alert Management", self.test_alert_management),
            ("Incident Management", self.test_incident_management),
            ("Suricata Integration", self.test_suricata_integration),
            ("System Metrics", self.test_system_metrics)
        ]
        
        passed = 0
        total = len(tests)
        
        for test_name, test_func in tests:
            try:
                if test_func():
                    passed += 1
            except Exception as e:
                self.log_test(f"{test_name} - Exception", False, f"Unexpected error: {e}")
        
        # Print summary
        self.print_summary(passed, total)
        return passed == total
    
    def print_summary(self, passed: int, total: int):
        """Print test summary."""
        print("\n" + "=" * 60)
        print("📊 TEST SUMMARY")
        print("=" * 60)
        
        for result in self.test_results:
            print(f"{result['status']}: {result['test']}")
            if result['details']:
                print(f"    {result['details']}")
        
        print(f"\n🎯 Overall Result: {passed}/{total} tests passed")
        
        if passed == total:
            print("🎉 ALL TESTS PASSED - System is fully functional!")
        else:
            print(f"⚠️ {total - passed} test(s) failed - System needs attention")
        
        print("=" * 60)

def main():
    """Run the functional testing suite."""
    tester = NIDSTester()
    success = tester.run_all_tests()
    
    if success:
        print("\n✅ NIDS System Verification: COMPLETE")
        print("The system is ready for production use!")
    else:
        print("\n❌ NIDS System Verification: FAILED")
        print("Please review failed tests and fix issues.")
    
    return 0 if success else 1

if __name__ == "__main__":
    exit(main())
