#!/usr/bin/env python3
"""
Database setup script for NIDS.
Creates PostgreSQL database and initializes schema.
"""

import subprocess
import sys
import logging
from pathlib import Path

# Add the app directory to Python path
sys.path.insert(0, str(Path(__file__).parent / "backend" / "app"))

from core.database import db_manager

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def setup_postgresql():
    """Set up PostgreSQL database and user."""
    print("🗄️ Setting up PostgreSQL Database")
    print("=" * 50)
    
    # Database configuration
    db_name = "nids"
    db_user = "nids_user"
    db_password = "nids_password"
    
    try:
        # Check if PostgreSQL is running
        result = subprocess.run(["pg_isready"], capture_output=True, text=True)
        if result.returncode != 0:
            print("❌ PostgreSQL is not running. Please start PostgreSQL service.")
            print("   On Ubuntu/Debian: sudo systemctl start postgresql")
            print("   On Kali Linux: sudo systemctl start postgresql")
            return False
        
        print("✅ PostgreSQL is running")
        
        # Create database and user
        commands = [
            # Create user
            f"sudo -u postgres psql -c \"CREATE USER {db_user} WITH PASSWORD '{db_password}';\"",
            # Create database
            f"sudo -u postgres psql -c \"CREATE DATABASE {db_name} OWNER {db_user};\"",
            # Grant privileges
            f"sudo -u postgres psql -c \"GRANT ALL PRIVILEGES ON DATABASE {db_name} TO {db_user};\""
        ]
        
        for cmd in commands:
            try:
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                if result.returncode == 0:
                    print(f"✅ Command executed successfully")
                else:
                    # Check if it's already exists error
                    if "already exists" in result.stderr:
                        print(f"ℹ️ Object already exists (OK)")
                    else:
                        print(f"❌ Command failed: {result.stderr}")
                        return False
            except Exception as e:
                print(f"❌ Failed to execute command: {e}")
                return False
        
        print(f"\n✅ Database '{db_name}' and user '{db_user}' created successfully")
        
        # Test connection
        database_url = f"postgresql://{db_user}:{db_password}@localhost/{db_name}"
        db_manager.database_url = database_url
        
        try:
            db_manager.initialize()
            print("✅ Database connection test successful")
            return True
        except Exception as e:
            print(f"❌ Database connection failed: {e}")
            return False
            
    except Exception as e:
        print(f"❌ Setup failed: {e}")
        return False

def create_sample_data():
    """Create sample data for testing."""
    print("\n📝 Creating Sample Data")
    print("=" * 30)
    
    try:
        from core.database import User, DetectionRule, SystemConfig
        from core.database import db_manager
        from sqlalchemy.orm import Session
        
        session = db_manager.get_session()
        
        # Create default admin user
        admin_user = User(
            username="admin",
            email="admin@mmu.ac.ug",
            password_hash="$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj6ukx.LrUpm",  # admin123
            role="admin",
            is_active=True
        )
        
        # Create sample detection rules
        sample_rules = [
            DetectionRule(
                rule_sid=2022275,
                rule_text="alert tcp any any -> $HOME_NET 22 (msg:\"ET SCAN Potential SSH Scan\"; flags:S; threshold:type both, track by_src, count 5, seconds 30; classtype:attempted-recon; sid:2022275; rev:3;)",
                category="Attempted Information Leak",
                severity=2,
                source="emerging-threats"
            ),
            DetectionRule(
                rule_sid=2020495,
                rule_text="alert tcp any any -> $HOME_NET 445 (msg:\"ET POLICY SMB Possible NTLMSVEy Windows NTLMSSP Negotiate\"; flow:to_server,established; content:\"|FF|SMB|A2|\"; depth:4; offset:4; content:\"|NT LMSSP|\"; distance:27; within:7; classtype:policy-violation; sid:2020495; rev:7;)",
                category="Potential Corporate Privacy Violation",
                severity=1,
                source="emerging-threats"
            )
        ]
        
        # Create system configuration
        config_entries = [
            SystemConfig(
                key="dedup_window_seconds",
                value={"value": 60},
                description="Alert deduplication window in seconds"
            ),
            SystemConfig(
                key="correlation_window_seconds",
                value={"value": 300},
                description="Alert correlation window in seconds"
            ),
            SystemConfig(
                key="alert_retention_days",
                value={"value": 90},
                description="Alert retention period in days"
            )
        ]
        
        # Add to session
        session.add(admin_user)
        for rule in sample_rules:
            session.add(rule)
        for config in config_entries:
            session.add(config)
        
        session.commit()
        session.close()
        
        print("✅ Sample data created successfully")
        print(f"   - Admin user: admin / admin123")
        print(f"   - Detection rules: {len(sample_rules)}")
        print(f"   - Config entries: {len(config_entries)}")
        
        return True
        
    except Exception as e:
        print(f"❌ Failed to create sample data: {e}")
        return False

def main():
    """Main setup function."""
    print("🚀 NIDS Database Setup")
    print("=" * 40)
    
    # Step 1: Set up PostgreSQL
    if not setup_postgresql():
        print("\n❌ Database setup failed. Please check the errors above.")
        return 1
    
    # Step 2: Create sample data
    if not create_sample_data():
        print("\n⚠️ Sample data creation failed, but database is ready.")
    
    print("\n🎉 Database setup completed successfully!")
    print("\nNext steps:")
    print("1. Update your NIDS service to use DatabaseNIDSService")
    print("2. Test the database integration")
    print("3. Run the test scripts to verify functionality")
    
    return 0

if __name__ == "__main__":
    sys.exit(main())
