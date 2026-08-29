from typing import List, Optional
from app.models.alert import Alert
from app.services.threat_engine import ThreatAnalysis

mock_proactive_alerts: List[Alert] = [
    Alert(
        id="ALT-1042",
        name="Possible Brute Force Attack",
        severity="High",
        sourceIp="198.51.100.23",
        destinationIp="10.0.0.5",
        eventType="Authentication Failure",
        status="Open",
        time="10 mins ago",
        risk_score=85,
        target_user="admin",
        target_host="prod-db-01",
        threat_analysis=ThreatAnalysis(
            threat_detected=True,
            threat_type="brute_force",
            severity="high",
            risk_score=85,
            confidence=0.95,
            evidence=[
                "47 failed authentication attempts within 3 minutes",
                "Originating source IP 198.51.100.23 (Russia)",
                "Targeting administrative account 'admin' on server prod-db-01"
            ],
            explanation="Proactive threat engine detected 47 failed login attempts from 198.51.100.23 targeting the admin account within 3 minutes.",
            recommended_actions=[
                "Block source IP 198.51.100.23 at firewall",
                "Force password reset for account admin",
                "Isolate server prod-db-01 for forensics"
            ]
        )
    ),
    Alert(
        id="ALT-1043",
        name="Suspicious PowerShell Execution",
        severity="Critical",
        sourceIp="10.0.5.22",
        destinationIp="10.0.5.22",
        eventType="Process Creation",
        status="Investigating",
        time="15 mins ago",
        risk_score=90,
        target_user="jdoe",
        target_host="wkst-104",
        threat_analysis=ThreatAnalysis(
            threat_detected=True,
            threat_type="malware",
            severity="critical",
            risk_score=90,
            confidence=0.98,
            evidence=[
                "Encoded PowerShell command spawned by unverified process on host wkst-104",
                "User jdoe executed elevated process"
            ],
            explanation="Proactive EDR rule detected base64-encoded PowerShell script execution attempting credential dumping.",
            recommended_actions=[
                "Isolate endpoint wkst-104 from local subnet",
                "Terminate process tree PID 4812"
            ]
        )
    ),
    Alert(
        id="ALT-1044",
        name="Foreign VPN Authentication",
        severity="Low",
        sourceIp="203.0.113.45",
        destinationIp="10.0.1.15",
        eventType="VPN Connection",
        status="Open",
        time="1 hour ago",
        risk_score=45,
        target_user="asmith",
        target_host="vpn-gateway",
        threat_analysis=ThreatAnalysis(
            threat_detected=True,
            threat_type="suspicious_activity",
            severity="low",
            risk_score=45,
            confidence=0.75,
            evidence=[
                "Successful VPN connection from China (203.0.113.45)",
                "User asmith typically authenticates from United States"
            ],
            explanation="Unusual geographical origin detected for user asmith VPN logon.",
            recommended_actions=[
                "Verify travel status with user asmith"
            ]
        )
    )
]

class ProactiveMonitoringService:
    @staticmethod
    def get_alerts() -> List[Alert]:
        return mock_proactive_alerts

    @staticmethod
    def update_alert_status(alert_id: str, new_status: str) -> Optional[Alert]:
        for alert in mock_proactive_alerts:
            if alert.id == alert_id:
                alert.status = new_status
                return alert
        return None
