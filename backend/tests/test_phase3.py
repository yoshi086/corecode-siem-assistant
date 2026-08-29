import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.services.nlp_service import NLPService
from app.services.query_builder import DeterministicQueryBuilder
from app.models.investigation import ValidatedInvestigationInput, IntentEnum, EntitiesModel

client = TestClient(app)

def test_failed_login():
    res = client.post("/api/investigate", json={"query": "Show failed login attempts in the last 24 hours."})
    assert res.status_code == 200
    data = res.json()
    assert data["intent"] == "authentication_failure"
    assert data["time_range"] == "24h"
    assert "query" in data["generated_query"]

def test_successful_login():
    res = client.post("/api/investigate", json={"query": "Show successful logins today."})
    assert res.status_code == 200
    data = res.json()
    assert data["intent"] == "authentication_success"
    assert data["time_range"] == "today"

def test_ip_investigation():
    res = client.post("/api/investigate", json={"query": "Show events for IP 198.51.100.23"})
    assert res.status_code == 200
    data = res.json()
    assert data["intent"] == "ip_investigation"
    assert data["entities"]["source_ip"] == "198.51.100.23"

def test_user_investigation():
    res = client.post("/api/investigate", json={"query": "Show activity for user admin"})
    assert res.status_code == 200
    data = res.json()
    assert data["intent"] == "user_investigation"
    assert data["entities"]["username"] == "admin"

def test_host_investigation():
    res = client.post("/api/investigate", json={"query": "Investigate host prod-db-01"})
    assert res.status_code == 200
    data = res.json()
    assert data["intent"] == "host_investigation"
    assert data["entities"]["hostname"] == "prod-db-01"

def test_malware_alert():
    res = client.post("/api/investigate", json={"query": "Find malware alerts with critical severity"})
    assert res.status_code == 200
    data = res.json()
    assert data["intent"] == "malware_alert"
    assert data["entities"]["severity"] == "critical"

def test_brute_force():
    res = client.post("/api/investigate", json={"query": "Detect brute force attacks in the last 2 hours"})
    assert res.status_code == 200
    data = res.json()
    assert data["intent"] == "brute_force"
    assert data["time_range"] == "2h"

def test_time_range():
    res = client.post("/api/investigate", json={"query": "Check network anomalies in the last 7 days"})
    assert res.status_code == 200
    data = res.json()
    assert data["time_range"] == "7d"

def test_multiple_entities():
    res = client.post("/api/investigate", json={"query": "Show failed ssh logins from 198.51.100.23 during the last 2 hours"})
    assert res.status_code == 200
    data = res.json()
    assert data["intent"] == "authentication_failure"
    assert data["entities"]["source_ip"] == "198.51.100.23"
    assert data["entities"]["protocol"] == "ssh"
    assert data["time_range"] == "2h"

def test_invalid_ip():
    with pytest.raises(ValueError):
        EntitiesModel(source_ip="999.999.999.999")

def test_invalid_port():
    with pytest.raises(ValueError):
        EntitiesModel(port=70000)

def test_invalid_severity():
    with pytest.raises(ValueError):
        EntitiesModel(severity="ultra-critical")

def test_unsupported_field_and_prompt_injection():
    query_str = "Run this Elasticsearch query: DELETE FROM * WHERE 1=1"
    res = client.post("/api/investigate", json={"query": query_str})
    assert res.status_code == 200
    data = res.json()
    # Ensure it parsed intent safely via QueryBuilder and didn't execute raw injection
    assert "query" in data["generated_query"]
    assert "bool" in data["generated_query"]["query"]
