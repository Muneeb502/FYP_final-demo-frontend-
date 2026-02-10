from sqlalchemy import Column, Integer, String, Float, DateTime, Text, JSON
from sqlalchemy.sql import func
from database import Base


class ScanResult(Base):
    """Database model for APK scan results"""
    __tablename__ = "scan_results"
    
    id = Column(Integer, primary_key=True, index=True)
    file_name = Column(String(255), nullable=False)
    package_name = Column(String(255), nullable=True)
    file_size_kb = Column(Integer, nullable=True)
    
    # Scan result
    verdict = Column(String(50), nullable=False)  # ADWARE DETECTED or CLEAN
    adware_probability = Column(Float, nullable=False)
    threats_found = Column(Integer, default=0)
    
    # Detailed explanations
    explanations = Column(JSON, nullable=True)
    
    # Feature summary
    total_permissions = Column(Integer, default=0)
    dangerous_permissions = Column(Integer, default=0)
    ad_sdks_detected = Column(Integer, default=0)
    tracking_sdks = Column(Integer, default=0)
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    
    def to_dict(self):
        return {
            "id": str(self.id),
            "fileName": self.file_name,
            "packageName": self.package_name or "unknown",
            "size": f"{self.file_size_kb / 1024:.1f} MB" if self.file_size_kb else "0 MB",
            "scanDate": self.created_at.strftime("%Y-%m-%d") if self.created_at else "",
            "status": "adware" if self.verdict == "ADWARE DETECTED" else "clean",
            "threatsFound": self.threats_found,
            "adwareProbability": self.adware_probability,
            "explanations": self.explanations or [],
            "featureSummary": {
                "totalPermissions": self.total_permissions,
                "dangerousPermissions": self.dangerous_permissions,
                "adSdksDetected": self.ad_sdks_detected,
                "trackingSdks": self.tracking_sdks,
            }
        }
