from fastapi import APIRouter, Depends
from typing import List
from app.models.alert import AlertResponse
from app.models.log_query import LogQueryRequest, LogQueryResponse
from app.services.mock_siem_service import MockSIEMService

router = APIRouter()
siem_service = MockSIEMService()

@router.get("", response_model=LogQueryResponse)
def get_logs():
    # Example generic search for the logs table
    req = LogQueryRequest(limit=50)
    events, total = siem_service.search(req)
    return LogQueryResponse(events=events, total=total)

@router.get("/alerts", response_model=AlertResponse)
def get_alerts():
    alerts = siem_service.get_alerts()
    return AlertResponse(alerts=alerts)
