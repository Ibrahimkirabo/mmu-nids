"""
PostgreSQL Database Models and ORM
Implements the database schema as specified in the system design document.
Uses SQLAlchemy for ORM functionality.
"""

from datetime import datetime, timezone
from typing import Optional, Dict, Any
from sqlalchemy import create_engine, Column, Integer, String, DateTime, Text, Boolean, Float, ForeignKey, JSON
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session, relationship
from sqlalchemy.dialects.postgresql import INET, BIGINT
import logging

logger = logging.getLogger(__name__)

Base = declarative_base()

class Alert(Base):
    """Alert table matching the system design document schema."""
    __tablename__ = "alerts"
    
    id = Column(BIGINT, primary_key=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=datetime.now(timezone.utc))
    source_ip = Column(INET, nullable=False)
    dest_ip = Column(INET, nullable=False)
    source_port = Column(Integer, nullable=True)
    dest_port = Column(Integer, nullable=True)
    protocol = Column(String(10), nullable=False)
    detection_type = Column(String(20), nullable=False)  # signature | anomaly | hybrid
    rule_id = Column(BIGINT, ForeignKey("detection_rules.id"), nullable=True)
    alert_name = Column(String(255), nullable=False)
    classification = Column(String(20), nullable=False)  # benign | suspicious | attack
    severity = Column(Integer, nullable=False)  # 1-10 scale
    ml_confidence = Column(Float, nullable=True)
    ml_prediction = Column(String(20), nullable=True)  # true_positive | false_positive
    status = Column(String(20), nullable=False, default="new")
    incident_id = Column(String(50), ForeignKey("incidents.id"), nullable=True)
    packet_metadata = Column(JSON, nullable=True)
    flow_features = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), nullable=False, default=datetime.now(timezone.utc), onupdate=datetime.now(timezone.utc))
    resolved_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    
    # Relationships
    rule = relationship("DetectionRule", back_populates="alerts")
    incident = relationship("Incident", back_populates="alerts")
    resolver = relationship("User", back_populates="resolved_alerts")
    feedback_records = relationship("AnalystFeedback", back_populates="alert")

class DetectionRule(Base):
    """Detection rules table for Suricata rule management."""
    __tablename__ = "detection_rules"
    
    id = Column(BIGINT, primary_key=True)
    rule_sid = Column(Integer, unique=True, nullable=False)
    rule_text = Column(Text, nullable=False)
    category = Column(String(100), nullable=True)
    severity = Column(Integer, nullable=False)  # 1=high, 2=medium, 3=low
    source = Column(String(50), nullable=True)  # emerging-threats | local | custom
    enabled = Column(Boolean, default=True, nullable=False)
    fp_count = Column(Integer, default=0, nullable=False)
    tp_count = Column(Integer, default=0, nullable=False)
    last_updated = Column(DateTime(timezone=True), nullable=True, default=datetime.now(timezone.utc))
    
    # Relationships
    alerts = relationship("Alert", back_populates="rule")

class AnalystFeedback(Base):
    """Analyst feedback table for ML retraining."""
    __tablename__ = "analyst_feedback"
    
    id = Column(BIGINT, primary_key=True)
    alert_id = Column(BIGINT, ForeignKey("alerts.id"), nullable=False)
    analyst_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    label = Column(String(20), nullable=False)  # true_positive | false_positive
    notes = Column(Text, nullable=True)
    used_in_training = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=datetime.now(timezone.utc))
    
    # Relationships
    alert = relationship("Alert", back_populates="feedback_records")
    analyst = relationship("User", back_populates="feedback")

class MLModel(Base):
    """ML model versioning and metadata."""
    __tablename__ = "ml_models"
    
    id = Column(Integer, primary_key=True)
    version = Column(String(20), nullable=False, unique=True)
    algorithm = Column(String(50), nullable=True)  # random_forest | svm | neural_net
    trained_at = Column(DateTime(timezone=True), nullable=False, default=datetime.now(timezone.utc))
    training_samples = Column(Integer, nullable=True)
    accuracy = Column(Float, nullable=True)
    precision_score = Column(Float, nullable=True)
    recall_score = Column(Float, nullable=True)
    f1_score = Column(Float, nullable=True)
    false_positive_rate = Column(Float, nullable=True)
    model_file_path = Column(String(500), nullable=True)
    is_active = Column(Boolean, default=False, nullable=False)
    notes = Column(Text, nullable=True)

class User(Base):
    """User management table."""
    __tablename__ = "users"
    
    id = Column(Integer, primary_key=True)
    username = Column(String(100), unique=True, nullable=False)
    email = Column(String(255), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), nullable=False)  # admin | analyst | viewer
    is_active = Column(Boolean, default=True, nullable=False)
    fcm_token = Column(String(500), nullable=True)
    last_login = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=datetime.now(timezone.utc))
    
    # Relationships
    resolved_alerts = relationship("Alert", back_populates="resolver")
    feedback = relationship("AnalystFeedback", back_populates="analyst")

class Incident(Base):
    """Incident management table."""
    __tablename__ = "incidents"
    
    id = Column(String(50), primary_key=True)  # Custom incident ID format
    source_ip = Column(INET, nullable=False)
    start_time = Column(DateTime(timezone=True), nullable=False, default=datetime.now(timezone.utc))
    last_update = Column(DateTime(timezone=True), nullable=False, default=datetime.now(timezone.utc))
    alert_count = Column(Integer, default=0, nullable=False)
    severity_score = Column(Float, nullable=False, default=0.0)
    attack_types = Column(JSON, nullable=True)  # List of attack types
    target_ips = Column(JSON, nullable=True)  # List of target IPs
    status = Column(String(20), default="active", nullable=False)  # active | resolved | false_positive
    resolved_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    resolution_notes = Column(Text, nullable=True)
    
    # Relationships
    alerts = relationship("Alert", back_populates="incident")
    resolver = relationship("User")

class SystemConfig(Base):
    """System configuration table."""
    __tablename__ = "system_config"
    
    key = Column(String(100), primary_key=True)
    value = Column(JSON, nullable=False)
    description = Column(Text, nullable=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=datetime.now(timezone.utc), onupdate=datetime.now(timezone.utc))
    updated_by = Column(Integer, ForeignKey("users.id"), nullable=True)

class DatabaseManager:
    """Database connection and session management."""
    
    def __init__(self, database_url: str = "postgresql://nids_user:nids_password@localhost/nids"):
        self.database_url = database_url
        self.engine = None
        self.SessionLocal = None
        
    def initialize(self) -> None:
        """Initialize database connection and create tables."""
        try:
            self.engine = create_engine(self.database_url, echo=False)
            self.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)
            
            # Create all tables
            Base.metadata.create_all(bind=self.engine)
            logger.info("Database initialized successfully")
            
        except Exception as e:
            logger.error(f"Failed to initialize database: {e}")
            raise
    
    def get_session(self) -> Session:
        """Get a database session."""
        if self.SessionLocal is None:
            raise RuntimeError("Database not initialized")
        return self.SessionLocal()
    
    def close(self) -> None:
        """Close database connection."""
        if self.engine:
            self.engine.dispose()
            logger.info("Database connection closed")

class AlertRepository:
    """Repository for alert operations."""
    
    def __init__(self, db: DatabaseManager):
        self.db = db
    
    def create_alert(self, alert_data: Dict[str, Any]) -> Alert:
        """Create a new alert."""
        session = self.db.get_session()
        try:
            alert = Alert(**alert_data)
            session.add(alert)
            session.commit()
            session.refresh(alert)
            return alert
        except Exception as e:
            session.rollback()
            logger.error(f"Failed to create alert: {e}")
            raise
        finally:
            session.close()
    
    def get_alert_by_id(self, alert_id: int) -> Optional[Alert]:
        """Get alert by ID."""
        session = self.db.get_session()
        try:
            return session.query(Alert).filter(Alert.id == alert_id).first()
        finally:
            session.close()
    
    def get_alerts(self, limit: int = 200, offset: int = 0, status: Optional[str] = None) -> list[Alert]:
        """Get alerts with optional filtering."""
        session = self.db.get_session()
        try:
            query = session.query(Alert).order_by(Alert.timestamp.desc())
            
            if status:
                query = query.filter(Alert.status == status)
            
            return query.limit(limit).offset(offset).all()
        finally:
            session.close()
    
    def update_alert_status(self, alert_id: int, status: str, resolved_by: Optional[int] = None) -> bool:
        """Update alert status."""
        session = self.db.get_session()
        try:
            alert = session.query(Alert).filter(Alert.id == alert_id).first()
            if alert:
                alert.status = status
                alert.updated_at = datetime.now(timezone.utc)
                if resolved_by:
                    alert.resolved_by = resolved_by
                session.commit()
                return True
            return False
        except Exception as e:
            session.rollback()
            logger.error(f"Failed to update alert status: {e}")
            return False
        finally:
            session.close()
    
    def get_alert_statistics(self) -> Dict[str, int]:
        """Get alert statistics."""
        session = self.db.get_session()
        try:
            total = session.query(Alert).count()
            attacks = session.query(Alert).filter(Alert.classification == "attack").count()
            suspicious = session.query(Alert).filter(Alert.classification == "suspicious").count()
            new_alerts = session.query(Alert).filter(Alert.status == "new").count()
            
            return {
                "total_alerts": total,
                "attack_alerts": attacks,
                "suspicious_alerts": suspicious,
                "new_alerts": new_alerts
            }
        finally:
            session.close()

class IncidentRepository:
    """Repository for incident operations."""
    
    def __init__(self, db: DatabaseManager):
        self.db = db
    
    def create_incident(self, incident_data: Dict[str, Any]) -> Incident:
        """Create a new incident."""
        session = self.db.get_session()
        try:
            incident = Incident(**incident_data)
            session.add(incident)
            session.commit()
            session.refresh(incident)
            return incident
        except Exception as e:
            session.rollback()
            logger.error(f"Failed to create incident: {e}")
            raise
        finally:
            session.close()
    
    def get_incident_by_id(self, incident_id: str) -> Optional[Incident]:
        """Get incident by ID."""
        session = self.db.get_session()
        try:
            return session.query(Incident).filter(Incident.id == incident_id).first()
        finally:
            session.close()
    
    def get_incidents(self, status: Optional[str] = None) -> list[Incident]:
        """Get incidents with optional filtering."""
        session = self.db.get_session()
        try:
            query = session.query(Incident).order_by(Incident.start_time.desc())
            
            if status:
                query = query.filter(Incident.status == status)
            
            return query.all()
        finally:
            session.close()
    
    def update_incident_status(self, incident_id: str, status: str, resolved_by: Optional[int] = None, notes: Optional[str] = None) -> bool:
        """Update incident status."""
        session = self.db.get_session()
        try:
            incident = session.query(Incident).filter(Incident.id == incident_id).first()
            if incident:
                incident.status = status
                incident.last_update = datetime.now(timezone.utc)
                if resolved_by:
                    incident.resolved_by = resolved_by
                if notes:
                    incident.resolution_notes = notes
                session.commit()
                return True
            return False
        except Exception as e:
            session.rollback()
            logger.error(f"Failed to update incident status: {e}")
            return False
        finally:
            session.close()
    
    def add_alert_to_incident(self, incident_id: str, alert_id: int) -> bool:
        """Add alert to incident."""
        session = self.db.get_session()
        try:
            alert = session.query(Alert).filter(Alert.id == alert_id).first()
            if alert:
                alert.incident_id = incident_id
                alert.updated_at = datetime.now(timezone.utc)
                session.commit()
                
                # Update incident alert count
                incident = session.query(Incident).filter(Incident.id == incident_id).first()
                if incident:
                    incident.alert_count += 1
                    incident.last_update = datetime.now(timezone.utc)
                    session.commit()
                
                return True
            return False
        except Exception as e:
            session.rollback()
            logger.error(f"Failed to add alert to incident: {e}")
            return False
        finally:
            session.close()

# Global database instance
db_manager = DatabaseManager()
alert_repo = AlertRepository(db_manager)
incident_repo = IncidentRepository(db_manager)
