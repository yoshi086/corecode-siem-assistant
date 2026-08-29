import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.services.threat_engine import ThreatEngine

client = TestClient(app)

def test_threat_brute_force():
    events = [
        {"event": {"category": "authentication", "action": "login", "outcome": "failure"}, "source": {"ip": "198.51.100.23"}},
        {"event": {"category": "authentication", "action": "login", "outcome": "failure"}, "source": {"ip": "198.51.100.23"}},
        {"event": {"category": "authentication", "action": "login", "outcome": "success"}, "source": {"ip": "198.51.100.23"}}
    ]
    analysis = ThreatEngine.analyze_events(events)
    assert analysis.threat_detected is True
    assert analysis.threat_type == "brute_force"
    assert analysis.risk_score >= 50
    assert len(analysis.evidence) >= 2

def test_threat_failed_login_threshold():
    events = [
        {"event": {"category": "authentication", "action": "login", "outcome": "failure"}, "source": {"ip": "10.0.0.1"}},
        {"event": {"category": "authentication", "action": "login", "outcome": "failure"}, "source": {"ip": "10.0.0.1"}}
    ]
    analysis = ThreatEngine.analyze_events(events)
    assert analysis.threat_detected is True
    assert analysis.threat_type == "failed_logins_threshold"

def test_threat_malware():
    events = [
        {"event": {"category": "malware", "action": "execution"}, "host": {"name": "wkst-104"}, "rule": {"name": "Suspicious PowerShell Execution"}}
    ]
    analysis = ThreatEngine.analyze_events(events)
    assert analysis.threat_detected is True
    assert analysis.threat_type == "malware"
    assert analysis.risk_score >= 30

def test_threat_port_scan():
    events = [
        {"event": {"category": "network", "action": "scan"}, "rule": {"name": "Port Scanning Activity"}}
    ]
    analysis = ThreatEngine.analyze_events(events)
    assert analysis.threat_detected is True
    assert analysis.threat_type == "port_scan"

def test_normal_activity_false_positive():
    events = [
        {"event": {"category": "authentication", "action": "login", "outcome": "success"}, "source": {"ip": "10.0.0.5"}}
    ]
    analysis = ThreatEngine.analyze_events(events)
    assert analysis.threat_detected is False
    assert analysis.risk_score == 0

def test_get_alerts_api():
    res = client.get("/api/alerts")
    assert res.status_code == 200
    data = res.json()
    assert "alerts" in data
    assert len(data["alerts"]) >= 3
    assert data["alerts"][0]["risk_score"] > 0

def test_update_alert_status_api():
    res = client.patch("/api/alerts/ALT-1042/status", json={"status": "Resolved"})
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "Resolved"

def test_update_nonexistent_alert_status():
    res = client.patch("/api/alerts/ALT-9999/status", json={"status": "Resolved"})
    assert res.status_code == 404

def test_evidence_verification():
    events = [
        {"event": {"category": "authentication", "action": "login", "outcome": "failure"}, "source": {"ip": "198.51.100.23", "geo": {"country_name": "Russia"}}}
    ]
    analysis = ThreatEngine.analyze_events(events)
    # Check that Russia is mentioned since it was in input events
    assert any("Russia" in e for e in analysis.evidence)
    # Check that nonexistent items like "hacker identity" are not fabricated
    assert not any("hacker" in e.lower() for e in analysis.evidence)
