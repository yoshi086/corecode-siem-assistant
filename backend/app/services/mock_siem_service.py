from typing import List, Dict, Any
from app.services.siem_service import SIEMService
from app.models.log_query import SIEMEvent, LogQueryRequest
from app.models.alert import Alert
from app.models.incident import Incident

# Expanded ECS-style synthetic security logs matching frontend data
mock_events = [
    {
        "@timestamp": "2026-08-29T15:10:00Z",
        "event": {"category": "authentication", "action": "ssh_login_failed", "outcome": "failure", "type": "authentication"},
        "source": {"ip": "185.220.101.4", "geo": {"country_name": "Russia", "city_name": "Moscow"}},
        "destination": {"ip": "10.0.0.5", "port": 22},
        "user": {"name": "admin"},
        "host": {"name": "prod-db-01"},
        "network": {"protocol": "ssh"},
        "rule": {"name": "Multiple Failed SSH Logins", "severity": "high"}
    },
    {
        "@timestamp": "2026-08-29T15:12:30Z",
        "event": {"category": "authentication", "action": "ssh_login_success", "outcome": "success", "type": "authentication"},
        "source": {"ip": "185.220.101.4", "geo": {"country_name": "Russia", "city_name": "Moscow"}},
        "destination": {"ip": "10.0.0.5", "port": 22},
        "user": {"name": "root"},
        "host": {"name": "prod-db-01"},
        "network": {"protocol": "ssh"},
        "rule": {"name": "Brute Force Success Escalation", "severity": "critical"}
    },
    {
        "@timestamp": "2026-08-29T15:05:00Z",
        "event": {"category": "process", "action": "powershell_encoded_execution", "outcome": "success", "type": "process"},
        "source": {"ip": "10.0.5.22"},
        "destination": {"ip": "10.0.5.22"},
        "user": {"name": "corp\\analyst1"},
        "host": {"name": "workstation-104"},
        "network": {"protocol": "local"},
        "rule": {"name": "Suspicious Encoded PowerShell Execution", "severity": "critical"}
    },
    {
        "@timestamp": "2026-08-29T14:48:20Z",
        "event": {"category": "network", "action": "unusual_outbound_data_transfer", "outcome": "success", "type": "network"},
        "source": {"ip": "10.0.4.50"},
        "destination": {"ip": "45.130.22.9", "port": 443},
        "user": {"name": "svc_backup"},
        "host": {"name": "file-server-01"},
        "network": {"protocol": "https"},
        "rule": {"name": "Large Outbound Data Transfer to Untrusted IP", "severity": "high"}
    },
    {
        "@timestamp": "2026-08-29T13:30:00Z",
        "event": {"category": "iam", "action": "kerberos_tgs_request_spn", "outcome": "success", "type": "iam"},
        "source": {"ip": "192.168.1.12", "geo": {"country_name": "China", "city_name": "Beijing"}},
        "destination": {"ip": "10.0.1.15", "port": 88},
        "user": {"name": "svc_deploy"},
        "host": {"name": "dc-replica-02"},
        "network": {"protocol": "kerberos"},
        "rule": {"name": "Kerberoasting SPN Ticket Request Surge", "severity": "high"}
    },
    {
        "@timestamp": "2026-08-29T12:00:00Z",
        "event": {"category": "network", "action": "port_scan_syn_burst", "outcome": "blocked", "type": "network"},
        "source": {"ip": "203.0.113.88", "geo": {"country_name": "Brazil", "city_name": "São Paulo"}},
        "destination": {"ip": "10.0.2.85", "port": 80},
        "user": {"name": "unknown"},
        "host": {"name": "web-srv-primary"},
        "network": {"protocol": "tcp"},
        "rule": {"name": "Reconnaissance Port Scan Burst", "severity": "medium"}
    }
]

mock_alerts = [
    {
        "id": "ALT-1042",
        "name": "Multiple Failed Logins & SSH Brute Force",
        "severity": "Critical",
        "sourceIp": "185.220.101.4",
        "destinationIp": "10.0.0.5",
        "eventType": "Authentication",
        "status": "Open",
        "time": "12 mins ago",
        "risk_score": 95,
        "target_user": "root",
        "target_host": "prod-db-01",
        "threat_analysis": {
            "threat_detected": True,
            "threat_type": "SSH Brute Force & Account Takeover",
            "severity": "Critical",
            "risk_score": 95,
            "confidence": 98,
            "evidence": [
                "12 failed SSH attempts within 2 minutes from 185.220.101.4 (Moscow, Russia)",
                "Successful root session created immediately following failure sequence",
                "Source IP identified in global threat intelligence feeds as active botnet node"
            ],
            "explanation": "A high-confidence password guessing attack succeeded in authenticating as root on production database prod-db-01.",
            "recommended_actions": [
                "Immediately terminate active SSH session for root on prod-db-01",
                "Block external IP 185.220.101.4 on edge firewall",
                "Enforce mandatory SSH key-based authentication and disable root password logins"
            ]
        }
    },
    {
        "id": "ALT-1043",
        "name": "Suspicious Encoded PowerShell Execution",
        "severity": "Critical",
        "sourceIp": "10.0.5.22",
        "destinationIp": "10.0.5.22",
        "eventType": "Process Creation",
        "status": "Investigating",
        "time": "19 mins ago",
        "risk_score": 96,
        "target_user": "corp\\analyst1",
        "target_host": "workstation-104",
        "threat_analysis": {
            "threat_detected": True,
            "threat_type": "Ransomware Staging & Inhibited Recovery",
            "severity": "Critical",
            "risk_score": 96,
            "confidence": 95,
            "evidence": [
                "Base64 encoded string decoded to IEX (New-Object Net.WebClient).DownloadString()",
                "Execution of 'vssadmin.exe delete shadows /all /quiet' attempting to disable host recovery",
                "User context: corp\\analyst1 executed process with administrative privileges"
            ],
            "explanation": "Classic ransomware pre-execution behavior attempting to wipe volume shadow copies prior to file encryption.",
            "recommended_actions": [
                "Isolate workstation-104 using EDR network containment",
                "Revoke Kerberos & Azure AD refresh tokens for corp\\analyst1",
                "Collect volatile RAM dump for forensic payload extraction"
            ]
        }
    },
    {
        "id": "ALT-1044",
        "name": "Anomalous DNS Tunneling & High Outbound Traffic",
        "severity": "High",
        "sourceIp": "10.0.4.50",
        "destinationIp": "45.130.22.9",
        "eventType": "Network",
        "status": "Open",
        "time": "36 mins ago",
        "risk_score": 84,
        "target_user": "svc_backup",
        "target_host": "file-server-01"
    },
    {
        "id": "ALT-1045",
        "name": "Kerberoasting & Pass-the-Hash Escalation",
        "severity": "High",
        "sourceIp": "192.168.1.12",
        "destinationIp": "10.0.1.15",
        "eventType": "Identity",
        "status": "Open",
        "time": "1.5 hours ago",
        "risk_score": 80,
        "target_user": "svc_deploy",
        "target_host": "dc-replica-02"
    }
]

mock_incidents = [
    {"id": "INC-201", "name": "Brute Force SSH Escalation on Auth Node", "severity": "Critical", "status": "In Progress", "time": "12 mins ago"},
    {"id": "INC-202", "name": "Potential Ransomware Activity (WannaCry Variant)", "severity": "Critical", "status": "In Progress", "time": "19 mins ago"},
    {"id": "INC-203", "name": "Data Exfiltration via DNS & HTTPS", "severity": "High", "status": "Open", "time": "36 mins ago"},
    {"id": "INC-204", "name": "Domain Controller Kerberoasting & Lateral Movement", "severity": "High", "status": "Open", "time": "1.5 hours ago"}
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
                {"title": "Total Events (24h)", "value": "1.4M", "trend": 6.4, "icon": "Activity"},
                {"title": "Active Alerts", "value": "4", "trend": 12.5, "icon": "AlertTriangle"},
                {"title": "Critical Alerts", "value": "2", "trend": 0, "icon": "Zap"},
                {"title": "Open Incidents", "value": "4", "trend": 2.1, "icon": "ShieldAlert"},
                {"title": "Failed Logins", "value": "1,420", "trend": 18.2, "icon": "Target"}
            ],
            "attack_activity": [
                {"id": "AA-1", "sourceIp": "185.220.101.4", "country": "Russia", "city": "Moscow", "eventCount": 1420, "severity": "Critical"},
                {"id": "AA-2", "sourceIp": "198.51.100.23", "country": "China", "city": "Beijing", "eventCount": 890, "severity": "High"},
                {"id": "AA-3", "sourceIp": "203.0.113.88", "country": "Brazil", "city": "São Paulo", "eventCount": 510, "severity": "Medium"},
                {"id": "AA-4", "sourceIp": "45.130.22.9", "country": "Netherlands", "city": "Amsterdam", "eventCount": 340, "severity": "High"}
            ],
            "alert_distribution": [
                {"name": "Critical", "value": 14, "color": "#EF4444"},
                {"name": "High", "value": 29, "color": "#F97316"},
                {"name": "Medium", "value": 68, "color": "#EAB308"},
                {"name": "Low", "value": 115, "color": "#3B82F6"}
            ],
            "system_status": [
                {"name": "Elasticsearch / OpenSearch", "status": "Online", "uptime": "99.9%"},
                {"name": "Wazuh Agent Manager", "status": "Online", "uptime": "99.8%"},
                {"name": "SIEM Connector Pipeline", "status": "Online", "uptime": "100%"},
                {"name": "AI Investigation Engine", "status": "Online", "uptime": "99.5%"},
                {"name": "Threat Intelligence Feeds", "status": "Degraded", "uptime": "95.0%"}
            ]
        }

    def get_alerts(self) -> List[Alert]:
        return [Alert(**a) for a in mock_alerts]

    def get_incidents(self) -> List[Incident]:
        return [Incident(**i) for i in mock_incidents]

    def get_timeline(self) -> List[dict]:
        return [{"time": e["@timestamp"], "count": 1} for e in mock_events]

    def get_top_source_ips(self) -> List[dict]:
        return [{"ip": "185.220.101.4", "count": 3}, {"ip": "10.0.5.22", "count": 2}, {"ip": "10.0.4.50", "count": 2}]
