from fastapi import APIRouter, Depends
from app.models.dashboard import DashboardResponse
from app.services.mock_siem_service import MockSIEMService

router = APIRouter()
siem_service = MockSIEMService()

@router.get("", response_model=DashboardResponse)
def get_dashboard():
    stats = siem_service.get_dashboard_statistics()
    return DashboardResponse(**stats)
