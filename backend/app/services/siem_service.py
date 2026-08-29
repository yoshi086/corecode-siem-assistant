from abc import ABC, abstractmethod
from typing import Dict, Any, List
from app.models.log_query import SIEMEvent, LogQueryRequest
from app.models.alert import Alert
from app.models.incident import Incident
from app.models.dashboard import Stat, AttackActivity, AlertDistribution, SystemStatus

class SIEMService(ABC):
    """
    Abstract Base Class for SIEM operations.
    All interactions with SIEM systems (Mock, Elasticsearch, Wazuh) must go through this abstraction.
    """
    
    @abstractmethod
    def search(self, query: LogQueryRequest) -> tuple[List[SIEMEvent], int]:
        pass

    @abstractmethod
    def get_dashboard_statistics(self) -> dict:
        pass

    @abstractmethod
    def get_alerts(self) -> List[Alert]:
        pass

    @abstractmethod
    def get_incidents(self) -> List[Incident]:
        pass

    @abstractmethod
    def get_timeline(self) -> List[dict]:
        pass

    @abstractmethod
    def get_top_source_ips(self) -> List[dict]:
        pass
