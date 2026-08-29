from typing import List, Dict, Any
from app.services.siem_service import SIEMService
from app.models.log_query import SIEMEvent, LogQueryRequest
from app.models.alert import Alert
from app.models.incident import Incident

# Expanded ECS-style synthetic security logs
mock_events = [
    {
        "@timestamp": "2024-02-28T10:15:30Z",
        "event": {"category": "authentication", "action": "login", "outcome": "failure", "type": "authentication"},
        "source": {"ip": "198.51.100.23", "geo": {"country_name": "Russia", "city_name": "Moscow"}},
        "destination": {"ip": "10.0.0.5", "port": 22},
        "user": {"name": "admin"},
        "host": {"name": "prod-db-01"},
        "network": {"protocol": "ssh"},
        "rule": {"name": "Multiple Failed Logins", "severity": "high"}
    },
    {
        "@timestamp": "2024-02-28T10:15:35Z",
        "event": {"category": "authentication", "action": "login", "outcome": "failure", "type": "authentication"},
        "source": {"ip": "198.51.100.23", "geo": {"country_name": "Russia", "city_name": "Moscow"}},
        "destination": {"ip": "10.0.0.5", "port": 22},
        "user": {"name": "root"},
        "host": {"name": "prod-db-01"},
        "network": {"protocol": "ssh"},
        "rule": {"name": "Multiple Failed Logins", "severity": "high"}
    },
    {
        "@timestamp": "2024-02-28T10:16:00Z",
        "event": {"category": "authentication", "action": "login", "outcome": "success", "type": "authentication"},
        "source": {"ip": "198.51.100.23", "geo": {"country_name": "Russia", "city_name": "Moscow"}},
        "destination": {"ip": "10.0.0.5", "port": 22},
        "user": {"name": "root"},
        "host": {"name": "prod-db-01"},
        "network": {"protocol": "ssh"},
        "rule": {"name": "Brute Force Success", "severity": "critical"}
    },
    {
        "@timestamp": "2024-02-28T11:05:12Z",
        "event": {"category": "malware", "action": "execution", "outcome": "success", "type": "process"},
        "source": {"ip": "10.0.5.22"},
        "destination": {"ip": "10.0.5.22"},
        "user": {"name": "jdoe"},
        "host": {"name": "wkst-104"},
        "network": {"protocol": "local"},
        "rule": {"name": "Suspicious PowerShell Execution", "severity": "critical"}
    },
    {
        "@timestamp": "2024-02-28T09:30:00Z",
        "event": {"category": "network", "action": "connection", "outcome": "success", "type": "connection"},
        "source": {"ip": "203.0.113.45", "geo": {"country_name": "China", "city_name": "Beijing"}},
        "destination": {"ip": "10.0.1.15", "port": 443},
        "user": {"name": "asmith"},
        "host": {"name": "vpn-gateway"},
        "network": {"protocol": "https"},
        "rule": {"name": "VPN Authentication", "severity": "low"}
    },
    {
        "@timestamp": "2024-02-28T12:00:00Z",
        "event": {"category": "network", "action": "scan", "outcome": "failure", "type": "network"},
        "source": {"ip": "198.51.100.99", "geo": {"country_name": "Brazil"}},
        "destination": {"ip": "10.0.0.10", "port": 80},
        "user": {"name": "unknown"},
        "host": {"name": "web-srv-01"},
        "network": {"protocol": "http"},
        "rule": {"name": "Port Scanning Activity", "severity": "medium"}
    }
]

mock_alerts = [
    {"id": "ALT-1042", "name": "Multiple Failed Logins", "severity": "High", "sourceIp": "198.51.100.23", "destinationIp": "10.0.0.5", "eventType": "Authentication", "status": "Open", "time": "10 mins ago"},
    {"id": "ALT-1043", "name": "Suspicious PowerShell Execution", "severity": "Critical", "sourceIp": "10.0.5.22", "destinationIp": "10.0.5.22", "eventType": "Process Creation", "status": "Investigating", "time": "15 mins ago"},
]

mock_incidents = [
    {"id": "INC-201", "name": "Potential Ransomware Activity", "severity": "Critical", "status": "In Progress", "time": "2 hours ago"},
    {"id": "INC-202", "name": "Data Exfiltration via DNS", "severity": "High", "status": "Open", "time": "5 hours ago"},
]

def _get_nested_field(doc: dict, field_path: str) -> Any:
    parts = field_path.split(".")
    curr = doc
    for p in parts:
        if isinstance(curr, dict) and p in curr:
            curr = curr[p]
        else:
            return None
    return curr

class MockSIEMService(SIEMService):
    def execute_dsl_query(self, dsl_query: Dict[str, Any]) -> List[Dict[str, Any]]:
        bool_clause = dsl_query.get("query", {}).get("bool", {})
        must_list = bool_clause.get("must", [])
        filter_list = bool_clause.get("filter", [])

        results = []
        for event in mock_events:
            if self._matches_clauses(event, must_list, is_must=True) and self._matches_clauses(event, filter_list, is_must=False):
                results.append(event)
        return results

    def _matches_clauses(self, event: dict, clauses: list, is_must: bool) -> bool:
        for clause in clauses:
            if "match" in clause:
                for k, v in clause["match"].items():
                    val = _get_nested_field(event, k)
                    if str(val).lower() != str(v).lower():
                        return False
            elif "term" in clause:
                for k, v in clause["term"].items():
                    val = _get_nested_field(event, k)
                    if str(val).lower() != str(v).lower():
                        return False
            elif "bool" in clause and "should" in clause["bool"]:
                should_list = clause["bool"]["should"]
                matched_any = False
                for s in should_list:
                    if self._matches_clauses(event, [s], is_must=True):
                        matched_any = True
                        break
                if not matched_any:
                    return False
        return True

    def search(self, query: LogQueryRequest) -> tuple[List[SIEMEvent], int]:
        filtered = []
        for e in mock_events:
            if query.event_type and e.get("event", {}).get("type") != query.event_type:
                continue
            if query.source_ip and e.get("source", {}).get("ip") != query.source_ip:
                continue
            if query.severity and e.get("rule", {}).get("severity") != query.severity.lower():
                continue
            filtered.append(SIEMEvent(**e))
        return filtered[:query.limit], len(filtered)

    def get_dashboard_statistics(self) -> dict:
        return {
            "kpis": [
                {"title": "Total Events (24h)", "value": "1.2M", "trend": 5.2, "icon": "Activity"},
                {"title": "Active Alerts", "value": "24", "trend": -12.5, "icon": "AlertTriangle"},
                {"title": "Critical Alerts", "value": "3", "trend": 0, "icon": "Zap"},
                {"title": "Open Incidents", "value": "8", "trend": 1.5, "icon": "ShieldAlert"},
                {"title": "Threats Detected", "value": "45", "trend": 8.4, "icon": "Target"}
            ],
            "attack_activity": [
                {"id": "AA-1", "sourceIp": "198.51.100.23", "country": "Russia", "city": "Moscow", "eventCount": 1250, "severity": "Critical"},
                {"id": "AA-2", "sourceIp": "203.0.113.45", "country": "China", "city": "Beijing", "eventCount": 840, "severity": "High"}
            ],
            "alert_distribution": [
                {"name": "Critical", "value": 12, "color": "#EF4444"},
                {"name": "High", "value": 34, "color": "#F97316"},
                {"name": "Medium", "value": 85, "color": "#EAB308"},
                {"name": "Low", "value": 140, "color": "#3B82F6"}
            ],
            "system_status": [
                {"name": "Elasticsearch", "status": "Online", "uptime": "99.9%"},
                {"name": "Wazuh", "status": "Online", "uptime": "99.8%"}
            ]
        }

    def get_alerts(self) -> List[Alert]:
        return [Alert(**a) for a in mock_alerts]

    def get_incidents(self) -> List[Incident]:
        return [Incident(**i) for i in mock_incidents]

    def get_timeline(self) -> List[dict]:
        return [{"time": e["@timestamp"], "count": 1} for e in mock_events]

    def get_top_source_ips(self) -> List[dict]:
        return [{"ip": "198.51.100.23", "count": 3}, {"ip": "10.0.5.22", "count": 1}]
