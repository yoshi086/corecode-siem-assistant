from enum import Enum
from typing import Optional, Dict, Any, List
import re
from pydantic import BaseModel, Field, field_validator

class IntentEnum(str, Enum):
    AUTHENTICATION_FAILURE = "authentication_failure"
    AUTHENTICATION_SUCCESS = "authentication_success"
    IP_INVESTIGATION = "ip_investigation"
    USER_INVESTIGATION = "user_investigation"
    HOST_INVESTIGATION = "host_investigation"
    MALWARE_ALERT = "malware_alert"
    NETWORK_ANOMALY = "network_anomaly"
    BRUTE_FORCE = "brute_force"
    GENERAL_SEARCH = "general_search"

class SeverityEnum(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

class ProtocolEnum(str, Enum):
    SSH = "ssh"
    HTTPS = "https"
    HTTP = "http"
    DNS = "dns"
    RDP = "rdp"
    LOCAL = "local"

class EntitiesModel(BaseModel):
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    username: Optional[str] = None
    hostname: Optional[str] = None
    country: Optional[str] = None
    protocol: Optional[ProtocolEnum] = None
    port: Optional[int] = None
    severity: Optional[SeverityEnum] = None

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        ip_pattern = r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"
        if not re.match(ip_pattern, v):
            raise ValueError(f"Invalid IP address format: {v}")
        parts = v.split(".")
        if any(int(part) > 255 for part in parts):
            raise ValueError(f"IP address out of range: {v}")
        return v

    @field_validator("port")
    @classmethod
    def validate_port(cls, v: Optional[int]) -> Optional[int]:
        if v is None:
            return v
        if not (1 <= v <= 65535):
            raise ValueError(f"Port must be between 1 and 65535: {v}")
        return v

class InvestigationRequest(BaseModel):
    query: str

class ValidatedInvestigationInput(BaseModel):
    intent: IntentEnum
    entities: EntitiesModel
    time_range: str = "24h"

    @field_validator("time_range")
    @classmethod
    def validate_time_range(cls, v: str) -> str:
        valid_ranges = ["1h", "2h", "24h", "today", "yesterday", "7d"]
        if v not in valid_ranges:
            return "24h"
        return v

from app.services.threat_engine import ThreatAnalysis

class InvestigationResponse(BaseModel):
    original_query: str
    intent: str
    entities: Dict[str, Any]
    time_range: str
    generated_query: Dict[str, Any]
    results: List[Dict[str, Any]]
    total_results: int
    threat_analysis: Optional[ThreatAnalysis] = None
