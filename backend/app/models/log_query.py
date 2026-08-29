from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List
from datetime import datetime

class GeoLocation(BaseModel):
    country_name: Optional[str] = None
    city_name: Optional[str] = None
    location: Optional[str] = None

class Source(BaseModel):
    ip: Optional[str] = None
    geo: Optional[GeoLocation] = None

class Destination(BaseModel):
    ip: Optional[str] = None
    port: Optional[int] = None

class Event(BaseModel):
    category: Optional[str] = None
    action: Optional[str] = None
    outcome: Optional[str] = None
    type: Optional[str] = None

class Rule(BaseModel):
    name: Optional[str] = None
    severity: Optional[str] = None

class User(BaseModel):
    name: Optional[str] = None

class Host(BaseModel):
    name: Optional[str] = None

class Network(BaseModel):
    protocol: Optional[str] = None

class SIEMEvent(BaseModel):
    timestamp: str = Field(alias="@timestamp")
    event: Optional[Event] = None
    source: Optional[Source] = None
    destination: Optional[Destination] = None
    user: Optional[User] = None
    host: Optional[Host] = None
    network: Optional[Network] = None
    rule: Optional[Rule] = None
    
    class Config:
        populate_by_name = True

class LogQueryRequest(BaseModel):
    time_range: Optional[str] = "24h"
    event_type: Optional[str] = None
    severity: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    limit: int = 100

class LogQueryResponse(BaseModel):
    events: List[SIEMEvent]
    total: int
