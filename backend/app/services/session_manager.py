import uuid
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field

class ConversationState(BaseModel):
    conversation_id: str
    history: List[Dict[str, Any]] = Field(default_factory=list)
    previous_queries: List[str] = Field(default_factory=list)
    current_target_ip: Optional[str] = None
    current_target_user: Optional[str] = None
    current_target_host: Optional[str] = None
    identified_ips: List[str] = Field(default_factory=list)
    identified_users: List[str] = Field(default_factory=list)
    identified_hosts: List[str] = Field(default_factory=list)
    last_intent: Optional[str] = None
    last_entities: Dict[str, Any] = Field(default_factory=dict)
    last_time_range: str = "24h"
    last_generated_query: Optional[Dict[str, Any]] = None
    last_results: List[Dict[str, Any]] = Field(default_factory=list)

class SessionManager:
    _sessions: Dict[str, ConversationState] = {}

    @classmethod
    def get_or_create_session(cls, conversation_id: Optional[str] = None) -> ConversationState:
        if not conversation_id or conversation_id not in cls._sessions:
            cid = conversation_id or str(uuid.uuid4())
            session = ConversationState(conversation_id=cid)
            cls._sessions[cid] = session
            return session
        return cls._sessions[conversation_id]

    @classmethod
    def clear_session(cls, conversation_id: str) -> None:
        if conversation_id in cls._sessions:
            del cls._sessions[conversation_id]

    @classmethod
    def update_session(cls, session: ConversationState) -> None:
        cls._sessions[session.conversation_id] = session
