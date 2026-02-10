from pydantic import BaseModel
from typing import List, Optional
from datetime import datetime


class ScanResultResponse(BaseModel):
    id: str
    fileName: str
    packageName: str
    size: str
    scanDate: str
    status: str  # "clean" or "adware"
    threatsFound: int
    adwareProbability: float
    explanations: List[str]
    featureSummary: dict

    class Config:
        from_attributes = True


class StatsResponse(BaseModel):
    totalScans: int
    adwareDetected: int
    cleanFiles: int
    detectionRate: float
    avgAdwareProbability: float  # Average probability of detected adware files


class UploadResponse(BaseModel):
    success: bool
    message: str
    scanResult: Optional[ScanResultResponse] = None
