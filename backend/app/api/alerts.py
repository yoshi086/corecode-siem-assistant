from fastapi import APIRouter, HTTPException
from app.models.alert import AlertResponse, AlertStatusUpdate, Alert
from app.services.proactive_monitoring import ProactiveMonitoringService

router = APIRouter()

@router.get("", response_model=AlertResponse)
def get_alerts():
    alerts = ProactiveMonitoringService.get_alerts()
    return AlertResponse(alerts=alerts)

@router.patch("/{alert_id}/status", response_model=Alert)
def update_alert_status(alert_id: str, body: AlertStatusUpdate):
    updated = ProactiveMonitoringService.update_alert_status(alert_id, body.status)
    if not updated:
        raise HTTPException(status_code=404, detail="Alert not found.")
    return updated
