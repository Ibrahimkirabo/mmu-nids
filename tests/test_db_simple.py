#!/usr/bin/env python3
"""
Simple test script to check database connectivity without FastAPI.
"""

import sys
from pathlib import Path

# Add the app directory to Python path
sys.path.insert(0, str(Path(__file__).parent / "backend" / "app"))

from core.database import db_manager, alert_repo

def test_database():
    """Test basic database connectivity."""
    print("🗄️ Testing Database Connectivity")
    print("=" * 40)
    
    try:
        # Initialize database
        db_manager.initialize()
        print("✅ Database initialized")
        
        # Test alert statistics
        stats = alert_repo.get_alert_statistics()
        print(f"✅ Alert statistics: {stats}")
        
        # Test getting alerts
        alerts = alert_repo.get_alerts(limit=5)
        print(f"✅ Retrieved {len(alerts)} alerts")
        
        if alerts:
            print(f"   First alert ID: {alerts[0].id}")
            print(f"   First alert source: {alerts[0].source_ip}")
        
        print("✅ Database connectivity test passed!")
        return True
        
    except Exception as e:
        print(f"❌ Database test failed: {e}")
        return False

if __name__ == "__main__":
    success = test_database()
    sys.exit(0 if success else 1)
