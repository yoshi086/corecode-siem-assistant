from pydantic import BaseModel

class ReportRequest(BaseModel):
    title: str
    type: str

class ReportResponse(BaseModel):
    status: str
    message: str
