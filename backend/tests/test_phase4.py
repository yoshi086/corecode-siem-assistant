import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.services.session_manager import SessionManager, ConversationState

client = TestClient(app)

def test_basic_investigation_start():
    res = client.post("/api/chat", json={"message": "Show failed login attempts in the last 24 hours."})
    assert res.status_code == 200
    data = res.json()
    assert "conversation_id" in data
    assert data["resolved_intent"] == "authentication_failure"

def test_ip_followup():
    cid = "test-session-ip-followup"
    # Turn 1: failed logins
    res1 = client.post("/api/chat", json={"conversation_id": cid, "message": "Show failed login attempts in the last 24 hours."})
    assert res1.status_code == 200

    # Turn 2: Which IP generated the most?
    res2 = client.post("/api/chat", json={"conversation_id": cid, "message": "Which IP generated the most?"})
    assert res2.status_code == 200
    data2 = res2.json()
    assert "185.220.101.4" in data2["response"] or "198.51.100.23" in data2["response"]

    # Turn 3: Show its activity
    res3 = client.post("/api/chat", json={"conversation_id": cid, "message": "Show its activity."})
    assert res3.status_code == 200
    data3 = res3.json()
    assert data3["resolved_entities"].get("source_ip") in ["185.220.101.4", "198.51.100.23"]

def test_user_followup():
    cid = "test-session-user-followup"
    res1 = client.post("/api/chat", json={"conversation_id": cid, "message": "Show activity for user admin"})
    assert res1.status_code == 200

    res2 = client.post("/api/chat", json={"conversation_id": cid, "message": "Show failed logins for this user"})
    assert res2.status_code == 200
    data2 = res2.json()
    assert data2["resolved_entities"].get("username") == "admin"

def test_host_followup():
    cid = "test-session-host-followup"
    res1 = client.post("/api/chat", json={"conversation_id": cid, "message": "Investigate host prod-db-01"})
    assert res1.status_code == 200

    res2 = client.post("/api/chat", json={"conversation_id": cid, "message": "Show critical events for this host"})
    assert res2.status_code == 200
    data2 = res2.json()
    assert data2["resolved_entities"].get("hostname") == "prod-db-01"

def test_time_range_change():
    cid = "test-session-timerange"
    res1 = client.post("/api/chat", json={"conversation_id": cid, "message": "Show events for IP 198.51.100.23"})
    assert res1.status_code == 200

    res2 = client.post("/api/chat", json={"conversation_id": cid, "message": "what about yesterday"})
    assert res2.status_code == 200
    data2 = res2.json()
    assert data2["time_range"] == "yesterday"
    assert data2["resolved_entities"].get("source_ip") == "198.51.100.23"

def test_severity_filter():
    cid = "test-session-severity"
    res1 = client.post("/api/chat", json={"conversation_id": cid, "message": "Show events for IP 198.51.100.23"})
    assert res1.status_code == 200

    res2 = client.post("/api/chat", json={"conversation_id": cid, "message": "only show critical events"})
    assert res2.status_code == 200
    data2 = res2.json()
    assert data2["resolved_entities"].get("severity") == "critical"

def test_multiple_filters():
    cid = "test-session-multifilters"
    res1 = client.post("/api/chat", json={"conversation_id": cid, "message": "Show failed ssh logins for user root from 198.51.100.23"})
    assert res1.status_code == 200
    data1 = res1.json()
    assert data1["resolved_entities"].get("source_ip") == "198.51.100.23"
    assert data1["resolved_entities"].get("username") == "root"
    assert data1["resolved_entities"].get("protocol") == "ssh"

def test_ambiguous_reference():
    cid = "test-session-ambiguous"
    session = SessionManager.get_or_create_session(cid)
    session.identified_ips = ["198.51.100.23", "203.0.113.45"]
    session.current_target_ip = None
    SessionManager.update_session(session)

    res = client.post("/api/chat", json={"conversation_id": cid, "message": "Show its activity."})
    assert res.status_code == 200
    data = res.json()
    assert data["ambiguous"] is True
    assert "multiple possible IP addresses" in data["response"]

def test_context_reset():
    cid = "test-session-reset"
    client.post("/api/chat", json={"conversation_id": cid, "message": "Show events for IP 198.51.100.23"})
    res_del = client.delete(f"/api/chat/{cid}")
    assert res_del.status_code == 200
    assert res_del.json()["status"] == "cleared"

def test_context_retention():
    cid = "test-session-retention"
    res1 = client.post("/api/chat", json={"conversation_id": cid, "message": "Show failed logins"})
    assert res1.status_code == 200

    res2 = client.post("/api/chat", json={"conversation_id": cid, "message": "from 198.51.100.23"})
    assert res2.status_code == 200
    data2 = res2.json()
    assert data2["resolved_entities"].get("source_ip") == "198.51.100.23"

def test_invalid_followup():
    res = client.post("/api/chat", json={"message": ""})
    assert res.status_code == 400

def test_security_validation():
    cid = "test-session-security"
    res = client.post("/api/chat", json={"conversation_id": cid, "message": "Show events where 1=1 or 'a'='a'"})
    assert res.status_code == 200
    data = res.json()
    assert "query" in data["generated_query"]
    assert "bool" in data["generated_query"]["query"]
