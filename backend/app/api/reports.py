import os
import uuid
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel
from app.services.report_generator import ReportGenerator
from app.services.session_manager import SessionManager

router = APIRouter()

REPORTS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "generated_reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

class GenerateReportRequest(BaseModel):
    conversation_id: Optional[str] = None
    title: Optional[str] = "SOC Security Investigation Report"

class ReportMeta(BaseModel):
    id: str
    title: str
    filename: str
    download_url: str
    created_at: str

reports_db: List[Dict[str, Any]] = []

@router.post("", response_model=Dict[str, Any])
def create_report(req: GenerateReportRequest):
    cid = req.conversation_id
    session_data = {}
    
    if cid:
        session = SessionManager.get_or_create_session(cid)
        session_data = {
            "investigation_id": cid[:8].upper(),
            "original_query": session.previous_queries[-1] if session.previous_queries else "Interactive Investigation",
            "intent": session.last_intent or "general_search",
            "time_range": session.last_time_range,
            "entities": session.last_entities,
            "generated_query": session.last_generated_query or {},
            "total_results": len(session.last_results),
            "threat_analysis": getattr(session, "last_threat_analysis", None)
        }
        if session.last_results:
            from app.services.threat_engine import ThreatEngine
            session_data["threat_analysis"] = ThreatEngine.analyze_events(session.last_results).model_dump()
    else:
        session_data = {
            "investigation_id": "INV-MOCK",
            "original_query": "Environment Security Overview",
            "intent": "general_search",
            "time_range": "24h",
            "entities": {"source_ip": "198.51.100.23"},
            "generated_query": {"match_all": {}},
            "total_results": 4,
            "threat_analysis": {
                "threat_detected": True,
                "threat_type": "brute_force",
                "severity": "high",
                "risk_score": 85,
                "confidence": 0.95,
                "evidence": ["47 failed login attempts from 198.51.100.23"],
                "recommended_actions": ["Block IP at firewall"]
            }
        }

    report_id = f"REP-{uuid.uuid4().hex[:6].upper()}"
    filename = f"SOC_Report_{report_id}.pdf"
    pdf_path = os.path.join(REPORTS_DIR, filename)

    try:
        ReportGenerator.generate_pdf(session_data, pdf_path)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to generate PDF report: {str(e)}")

    download_url = f"/api/reports/download/{filename}"
    meta = {
        "id": report_id,
        "title": req.title or "SOC Security Report",
        "filename": filename,
        "download_url": download_url,
        "created_at": "Just now"
    }
    reports_db.insert(0, meta)

    return {
        "status": "Success",
        "message": "Report generated successfully.",
        "report": meta
    }

@router.get("")
def list_reports():
    return {"reports": reports_db}

@router.get("/download/{filename}")
def download_report(filename: str):
    pdf_path = os.path.join(REPORTS_DIR, filename)
    if not os.path.exists(pdf_path):
        raise HTTPException(status_code=404, detail="Report file not found.")
    return FileResponse(pdf_path, media_type="application/pdf", filename=filename)
