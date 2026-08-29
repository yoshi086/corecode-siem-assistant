from fastapi import APIRouter
from app.models.incident import IncidentResponse
from app.services.mock_siem_service import MockSIEMService

router = APIRouter()
siem_service = MockSIEMService()

@router.get("", response_model=IncidentResponse)
def get_incidents():
    incidents = siem_service.get_incidents()
    return IncidentResponse(incidents=incidents)
