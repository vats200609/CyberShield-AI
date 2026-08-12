from datetime import datetime

from sqlalchemy import Column, Integer, String, Text, DateTime

from app.database import Base


class ScanHistory(Base):
    __tablename__ = "scan_history"

    id = Column(Integer, primary_key=True, index=True)

    scan_type = Column(String(20), nullable=False)
    input_data = Column(Text, nullable=False)

    risk_level = Column(String(20), nullable=False)
    risk_score = Column(Integer, nullable=False)

    threat_type = Column(String(100), nullable=False)
    confidence = Column(Integer, nullable=False)

    explanation = Column(Text, nullable=True)
    recommendation = Column(Text, nullable=True)

    created_at = Column(
        DateTime,
        default=datetime.utcnow
    )