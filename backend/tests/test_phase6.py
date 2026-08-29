import os
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.services.report_generator import ReportGenerator

client = TestClient(app)

def test_pdf_report_generator_file_creation(tmp_path):
    output_pdf = os.path.join(tmp_path, "test_report.pdf")
    sample_data = {
        "investigation_id": "TEST-101",
        "original_query": "Show failed logins",
        "intent": "authentication_failure",
        "time_range": "24h",
        "entities": {"source_ip": "198.51.100.23"},
        "generated_query": {"match": {"event.category": "authentication"}},
        "total_results": 5,
        "threat_analysis": {
            "threat_detected": True,
            "threat_type": "brute_force",
            "severity": "high",
            "risk_score": 85,
            "confidence": 0.95,
            "evidence": ["5 failed logins"],
            "recommended_actions": ["Block IP"]
        }
    }
    result_path = ReportGenerator.generate_pdf(sample_data, output_pdf)
    assert os.path.exists(result_path)
    assert os.path.getsize(result_path) > 1000

def test_create_report_api():
    res = client.post("/api/reports", json={"title": "SOC Demo Report"})
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "Success"
    assert "report" in data
    assert "download_url" in data["report"]

def test_download_report_api():
    # First create a report
    res = client.post("/api/reports", json={"title": "SOC Download Test"})
    data = res.json()
    filename = data["report"]["filename"]

    # Now download it
    res_down = client.get(f"/api/reports/download/{filename}")
    assert res_down.status_code == 200
    assert res_down.headers["content-type"] == "application/pdf"

def test_chat_generate_report_command():
    cid = "test-session-report-cmd"
    # Turn 1: query
    client.post("/api/chat", json={"conversation_id": cid, "message": "Show failed logins"})
    # Turn 2: Generate report
    res = client.post("/api/chat", json={"conversation_id": cid, "message": "Generate a report."})
    assert res.status_code == 200
    data = res.json()
    assert data["resolved_intent"] == "generate_report"
    assert "✓ Report generated successfully" in data["response"]

def test_complete_demo1_conversational_flow():
    cid = "demo1-flow"
    # Step 1: Show failed logins
    r1 = client.post("/api/chat", json={"conversation_id": cid, "message": "Show failed login attempts in the last 24 hours."})
    assert r1.status_code == 200
    assert r1.json()["resolved_intent"] == "authentication_failure"

    # Step 2: Which IP generated the most?
    r2 = client.post("/api/chat", json={"conversation_id": cid, "message": "Which IP generated the most?"})
    assert r2.status_code == 200

    # Step 3: Show its activity
    r3 = client.post("/api/chat", json={"conversation_id": cid, "message": "Show its activity."})
    assert r3.status_code == 200

    # Step 4: Is this suspicious?
    r4 = client.post("/api/chat", json={"conversation_id": cid, "message": "only show critical events"})
    assert r4.status_code == 200

    # Step 5: Generate a report
    r5 = client.post("/api/chat", json={"conversation_id": cid, "message": "Generate a report."})
    assert r5.status_code == 200
    assert "✓ Report generated successfully" in r5.json()["response"]

def test_complete_demo2_proactive_flow():
    # Step 1: Alert trigger
    res_alerts = client.get("/api/alerts")
    assert res_alerts.status_code == 200
    alerts = res_alerts.json()["alerts"]
    top_alert = alerts[0]
    assert top_alert["risk_score"] >= 80

    # Step 2: Analyst clicks investigate context transfer
    cid = "demo2-flow"
    investigate_prompt = f"I detected a possible {top_alert['name']} from {top_alert['sourceIp']} targeting {top_alert['target_user']}"
    r_inv = client.post("/api/chat", json={"conversation_id": cid, "message": investigate_prompt})
    assert r_inv.status_code == 200
    assert r_inv.json()["resolved_entities"].get("source_ip") == top_alert["sourceIp"]
