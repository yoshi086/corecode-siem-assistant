from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}

def test_dashboard():
    response = client.get("/api/dashboard")
    assert response.status_code == 200
    data = response.json()
    assert "kpis" in data
    assert "attack_activity" in data
    assert "alert_distribution" in data
    assert "system_status" in data

def test_logs():
    response = client.get("/api/logs")
    assert response.status_code == 200
    data = response.json()
    assert "events" in data
    assert "total" in data

def test_alerts():
    response = client.get("/api/logs/alerts")
    assert response.status_code == 200
    data = response.json()
    assert "alerts" in data
    assert isinstance(data["alerts"], list)

def test_incidents():
    response = client.get("/api/incidents")
    assert response.status_code == 200
    data = response.json()
    assert "incidents" in data
    assert isinstance(data["incidents"], list)

def test_investigate():
    response = client.post("/api/investigate", json={"query": "test query"})
    assert response.status_code == 200
    data = response.json()
    assert "intent" in data
    assert "generated_query" in data
    assert "results" in data

def test_chat():
    response = client.post("/api/chat", json={"message": "hello"})
    assert response.status_code == 200
    data = response.json()
    assert "response" in data
    assert "resolved_entities" in data

def test_reports():
    response = client.post("/api/reports", json={"title": "Weekly", "type": "pdf"})
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "Success"
