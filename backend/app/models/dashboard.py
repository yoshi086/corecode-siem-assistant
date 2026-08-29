from pydantic import BaseModel
from typing import List, Optional

class Stat(BaseModel):
    title: str
    value: str
    trend: float
    icon: str

class AttackActivity(BaseModel):
    id: str
    sourceIp: str
    country: str
    city: str
    eventCount: int
    severity: str

class AlertDistribution(BaseModel):
    name: str
    value: int
    color: str

class SystemStatus(BaseModel):
    name: str
    status: str
    uptime: str

class DashboardResponse(BaseModel):
    kpis: List[Stat]
    attack_activity: List[AttackActivity]
    alert_distribution: List[AlertDistribution]
    system_status: List[SystemStatus]
