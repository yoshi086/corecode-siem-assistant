from pydantic import BaseModel
from typing import List, Optional
from app.services.threat_engine import ThreatAnalysis

class Alert(BaseModel):
    id: str
    name: str
    severity: str
    sourceIp: str
    destinationIp: str
    eventType: str
    status: str
    time: str
    risk_score: int = 0
    target_user: Optional[str] = "admin"
    target_host: Optional[str] = "prod-db-01"
    threat_analysis: Optional[ThreatAnalysis] = None

class AlertResponse(BaseModel):
    alerts: List[Alert]

class AlertStatusUpdate(BaseModel):
    status: str
