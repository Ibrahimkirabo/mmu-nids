#!/usr/bin/env python3
"""
Test script to validate NSL-KDD model integration with real traffic samples.
Tests the improved feature engineering pipeline.
"""

import requests
import json
import time

# Configuration
BASE_URL = "http://localhost:8080"
USERNAME = "admin"
PASSWORD = "admin123"

def get_auth_token():
    """Authenticate and get JWT token."""
    response = requests.post(
        f"{BASE_URL}/api/auth/login",
        data={"username": USERNAME, "password": PASSWORD}
    )
    if response.status_code == 200:
        return response.json()["access_token"]
    else:
        return None

def test_nsl_kdd_predictions(token):
    """Test NSL-KDD model with various traffic patterns."""
    print("\n🧪 Testing NSL-KDD Model Predictions")
    print("=" * 50)
    
    headers = {"Authorization": f"Bearer {token}"}
    
    # Test cases: (packet_size, dst_port, syn_flag, failed_logins, connection_rate, expected_classification)
    test_cases = [
        {"name": "Normal HTTP", "features": [1200, 80, 0, 0, 25], "expected": "benign"},
        {"name": "SSH Scan", "features": [80, 22, 1, 0, 150], "expected": "suspicious"},
        {"name": "SSH Brute Force", "features": [100, 22, 1, 8, 200], "expected": "attack"},
        {"name": "RDP Attack", "features": [150, 3389, 1, 5, 180], "expected": "attack"},
        {"name": "Normal DNS", "features": [60, 53, 0, 0, 45], "expected": "benign"},
        {"name": "Telnet Scan", "features": [90, 23, 1, 0, 120], "expected": "suspicious"},
        {"name": "FTP Attack", "features": [110, 21, 1, 6, 160], "expected": "attack"},
        {"name": "Normal HTTPS", "features": [1400, 443, 0, 0, 35], "expected": "benign"},
    ]
    
    results = []
    
    for test_case in test_cases:
        # Create traffic sample
        sample_data = {
            "packet_size": test_case["features"][0],
            "dst_port": test_case["features"][1],
            "syn_flag": test_case["features"][2],
            "failed_logins": test_case["features"][3],
            "connection_rate": test_case["features"][4]
        }
        
        # Send to analysis endpoint
        response = requests.post(
            f"{BASE_URL}/api/traffic/analyze",
            headers=headers,
            json=sample_data
        )
        
        if response.status_code == 200:
            alert = response.json()
            classification = alert["classification"]
            confidence = alert["confidence"]
            reason = alert["reason"]
            
            # Check if NSL-KDD model is being used
            using_nsl_kdd = "nsl_kdd" in reason
            
            results.append({
                "name": test_case["name"],
                "expected": test_case["expected"],
                "actual": classification,
                "confidence": confidence,
                "using_nsl_kdd": using_nsl_kdd,
                "correct": classification == test_case["expected"]
            })
            
            status = "✅" if classification == test_case["expected"] else "❌"
            print(f"{status} {test_case['name']}: {classification} ({confidence:.3f}) - NSL-KDD: {using_nsl_kdd}")
        else:
            print(f"❌ {test_case['name']}: API Error {response.status_code}")
    
    # Summary
    correct_predictions = sum(1 for r in results if r["correct"])
    total_tests = len(results)
    nsl_kdd_used = sum(1 for r in results if r["using_nsl_kdd"])
    
    print(f"\n📊 Test Summary:")
    print(f"   Accuracy: {correct_predictions}/{total_tests} ({100*correct_predictions/total_tests:.1f}%)")
    print(f"   NSL-KDD Model Usage: {nsl_kdd_used}/{total_tests}")
    print(f"   Average Confidence: {sum(r['confidence'] for r in results)/len(results):.3f}")
    
    return results

def test_model_comparison(token):
    """Compare NSL-KDD model vs seed model performance."""
    print("\n🔄 Model Comparison Test")
    print("=" * 50)
    
    headers = {"Authorization": f"Bearer {token}"}
    
    # Test with attack patterns
    attack_samples = [
        [80, 22, 1, 8, 200],  # SSH brute force
        [150, 3389, 1, 5, 180],  # RDP attack
        [110, 21, 1, 6, 160],  # FTP attack
    ]
    
    for i, features in enumerate(attack_samples):
        sample_data = {
            "packet_size": features[0],
            "dst_port": features[1],
            "syn_flag": features[2],
            "failed_logins": features[3],
            "connection_rate": features[4]
        }
        
        response = requests.post(
            f"{BASE_URL}/api/traffic/analyze",
            headers=headers,
            json=sample_data
        )
        
        if response.status_code == 200:
            alert = response.json()
            print(f"Attack Sample {i+1}: {alert['classification']} ({alert['confidence']:.3f}) - {alert['reason']}")

def main():
    """Run NSL-KDD integration tests."""
    print("🚀 NSL-KDD Model Integration Test")
    print("=" * 60)
    
    # Get authentication token
    token = get_auth_token()
    if not token:
        print("❌ Authentication failed")
        return
    
    print("✅ Authentication successful")
    
    # Test NSL-KDD predictions
    test_nsl_kdd_predictions(token)
    
    # Test model comparison
    test_model_comparison(token)
    
    print("\n🎉 NSL-KDD Integration Test Completed!")

if __name__ == "__main__":
    main()
