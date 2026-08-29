from pydantic import BaseModel
from typing import List, Optional, Dict, Any

class ChatRequest(BaseModel):
    message: str
    conversation_id: Optional[str] = None

from app.services.threat_engine import ThreatAnalysis

class ChatResponse(BaseModel):
    conversation_id: str
    response: str
    resolved_intent: str
    resolved_entities: Dict[str, Any]
    time_range: str
    generated_query: Dict[str, Any]
    results: List[Dict[str, Any]]
    total_results: int
    ambiguous: bool = False
    suggested_actions: List[str] = []
    threat_analysis: Optional[ThreatAnalysis] = None
