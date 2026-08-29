from pydantic import BaseModel
from typing import List

class Incident(BaseModel):
    id: str
    name: str
    severity: str
    status: str
    time: str

class IncidentResponse(BaseModel):
    incidents: List[Incident]
