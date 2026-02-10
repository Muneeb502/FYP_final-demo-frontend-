import os
import shutil
import tempfile
import logging
import asyncio
from typing import List, Generator
from fastapi import FastAPI, UploadFile, File, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from sqlalchemy import func

from database import engine, get_db, Base
from models import ScanResult
from schemas import ScanResultResponse, StatsResponse, UploadResponse
from pyapktool.features import extract_basic_features, features_to_vector
import tensorflow as tf
import numpy as np
import json

# Suppress TensorFlow logs
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '2'
logging.getLogger("androguard").setLevel(logging.WARNING)

# Create database tables
Base.metadata.create_all(bind=engine)

# Initialize FastAPI app
app = FastAPI(
    title="TinyML APK Adware Detection API",
    description="API for scanning APK files for adware detection",
    version="1.0.0"
)

# CORS configuration for frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000", "http://127.0.0.1:5173", "http://localhost:8080", "http://127.0.0.1:8080"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Load the trained model at startup
MODEL_PATH = os.path.join(os.path.dirname(__file__), "saved", "model_finetuned.h5")
VECTOR_SPEC_PATH = os.path.join(os.path.dirname(__file__), "saved", "vector_spec.json")

model = None
vector_spec = None


@app.on_event("startup")
async def load_model():
    """Load the trained model on startup"""
    global model, vector_spec
    
    if os.path.exists(MODEL_PATH):
        model = tf.keras.models.load_model(MODEL_PATH)
        print(f"✅ Model loaded from {MODEL_PATH}")
    else:
        print(f"⚠️ Model not found at {MODEL_PATH}")
    
    if os.path.exists(VECTOR_SPEC_PATH):
        with open(VECTOR_SPEC_PATH, 'r') as f:
            vector_spec = json.load(f)
        print(f"✅ Vector spec loaded ({len(vector_spec)} features)")
    else:
        print(f"⚠️ Vector spec not found at {VECTOR_SPEC_PATH}")


def scan_apk_file(apk_path: str) -> dict:
    """Scan an APK file and return results"""
    global model, vector_spec
    
    if model is None:
        raise HTTPException(status_code=500, detail="Model not loaded")
    
    # Extract features
    features = extract_basic_features(apk_path)
    vec, _ = features_to_vector(features, vector_spec=vector_spec)
    X = np.expand_dims(vec, 0)
    
    # Predict
    prob = float(model.predict(X, verbose=0)[0, 0])
    
    # Determine verdict (only ADWARE DETECTED or CLEAN)
    if prob >= 0.5:
        verdict = "ADWARE DETECTED"
        threats_found = int(prob * 10)
    else:
        verdict = "CLEAN"
        threats_found = 0
    
    # Generate explanations
    explanations = generate_explanations(features, prob)
    
    return {
        "package_name": features.get("package_name", "unknown"),
        "file_size_kb": features.get("file_size_kb", 0),
        "verdict": verdict,
        "adware_probability": round(prob, 4),
        "threats_found": threats_found,
        "explanations": explanations,
        "total_permissions": features.get("total_permission_count", 0),
        "dangerous_permissions": features.get("dangerous_permission_count", 0),
        "ad_sdks_detected": features.get("total_ad_sdk_indicators", 0),
        "tracking_sdks": features.get("tracking_sdk_count", 0),
    }


def generate_explanations(features: dict, prob: float) -> List[str]:
    """Generate human-readable explanations for the scan result"""
    reasons = []
    
    # Ad-related indicators
    if features.get('total_ad_sdk_indicators', 0) >= 3:
        reasons.append(f"Multiple ad SDKs detected ({features.get('total_ad_sdk_indicators')})")
    if features.get('background_ad_service', 0):
        reasons.append('Background ad service detected')
    if features.get('ad_in_non_ad_activity', 0):
        reasons.append('Ads embedded in non-ad activities')
    if features.get('popup_indicator', 0):
        reasons.append('Popup/overlay ad patterns detected')
    if features.get('interstitial_ad_count', 0) > 3:
        reasons.append(f"High interstitial ad count ({features.get('interstitial_ad_count')})")
    
    # Suspicious behavior
    if features.get('suspicious_url_count', 0) > 5:
        reasons.append(f"High number of hardcoded URLs ({features.get('suspicious_url_count')})")
    if features.get('hardcoded_ip_count', 0) > 2:
        reasons.append(f"Hardcoded IP addresses found ({features.get('hardcoded_ip_count')})")
    if features.get('dynamic_code_loading', 0):
        reasons.append('Dynamic code loading detected (DexClassLoader)')
    if features.get('reflection_usage', 0):
        reasons.append('Heavy reflection usage detected')
    if features.get('obfuscation_detected', 0):
        reasons.append('Code obfuscation detected')
    if features.get('string_encryption_detected', 0):
        reasons.append('String encryption detected')
    
    # Dangerous permissions
    if features.get('dangerous_permission_count', 0) >= 5:
        reasons.append(f"High dangerous permission count ({features.get('dangerous_permission_count')})")
    if features.get('perm_SEND_SMS', 0):
        reasons.append('Requests SEND_SMS permission')
    if features.get('perm_READ_SMS', 0):
        reasons.append('Requests READ_SMS permission')
    if features.get('perm_CALL_PHONE', 0):
        reasons.append('Requests CALL_PHONE permission')
    
    # Tracking
    if features.get('tracking_sdk_count', 0) >= 3:
        reasons.append(f"Multiple tracking SDKs ({features.get('tracking_sdk_count')})")
    
    return reasons


def scan_apk_with_progress(apk_path: str, filename: str) -> Generator[str, None, dict]:
    """
    Scan APK with progress events for SSE streaming.
    Yields SSE-formatted events for each step.
    Returns the final result dict.
    """
    global model, vector_spec
    
    print(f"\n{'='*60}")
    print(f"🔍 SCAN STARTED: {filename}")
    print(f"{'='*60}")
    
    if model is None:
        print("❌ ERROR: Model not loaded!")
        yield f"data: {json.dumps({'step': 'error', 'message': 'Model not loaded'})}\n\n"
        return None
    
    # Step 1: Uploading complete (file already saved when this is called)
    print("📤 Step 1: APK uploaded to server")
    yield f"data: {json.dumps({'step': 'uploading', 'progress': 25, 'message': 'APK uploaded to server'})}\n\n"
    
    # Step 2: Extracting features
    print("🔧 Step 2: Starting feature extraction...")
    yield f"data: {json.dumps({'step': 'extracting', 'progress': 30, 'message': 'Starting feature extraction...'})}\n\n"
    
    try:
        features = extract_basic_features(apk_path)
        print(f"   ✅ Features extracted: {len(features)} attributes")
        print(f"   📦 Package: {features.get('package_name', 'unknown')}")
        print(f"   📊 Permissions: {features.get('total_permission_count', 0)} total, {features.get('dangerous_permission_count', 0)} dangerous")
        print(f"   📺 Ad SDKs: {features.get('total_ad_sdk_indicators', 0)}")
        
        vec, _ = features_to_vector(features, vector_spec=vector_spec)
        X = np.expand_dims(vec, 0)
        print(f"   ✅ Feature vector created: shape {X.shape}")
    except Exception as e:
        print(f"   ❌ Feature extraction FAILED: {str(e)}")
        yield f"data: {json.dumps({'step': 'error', 'message': f'Feature extraction failed: {str(e)}'})}\n\n"
        return None
    
    print("   ✅ Feature extraction complete")
    yield f"data: {json.dumps({'step': 'extracting', 'progress': 60, 'message': 'Features extracted successfully'})}\n\n"
    
    # Step 3: ML Detection
    print("🤖 Step 3: Running ML model prediction...")
    yield f"data: {json.dumps({'step': 'detecting', 'progress': 65, 'message': 'Running ML model...'})}\n\n"
    
    try:
        prob = float(model.predict(X, verbose=0)[0, 0])
        print(f"   ✅ Prediction complete: probability = {prob:.4f}")
    except Exception as e:
        print(f"   ❌ ML detection FAILED: {str(e)}")
        yield f"data: {json.dumps({'step': 'error', 'message': f'ML detection failed: {str(e)}'})}\n\n"
        return None
    
    print("   ✅ ML detection complete")
    yield f"data: {json.dumps({'step': 'detecting', 'progress': 85, 'message': 'Detection complete'})}\n\n"
    
    # Step 4: Generate report
    print("📝 Step 4: Generating report...")
    yield f"data: {json.dumps({'step': 'reporting', 'progress': 90, 'message': 'Generating report...'})}\n\n"
    
    # Determine verdict
    if prob >= 0.5:
        verdict = "ADWARE DETECTED"
        threats_found = int(prob * 10)
        print(f"   🚨 VERDICT: {verdict} (probability: {prob:.4f})")
    else:
        verdict = "CLEAN"
        threats_found = 0
        print(f"   ✅ VERDICT: {verdict} (probability: {prob:.4f})")
    
    explanations = generate_explanations(features, prob)
    if explanations:
        print(f"   📋 Explanations: {len(explanations)} reasons")
        for reason in explanations[:3]:  # Show first 3
            print(f"      - {reason}")
        if len(explanations) > 3:
            print(f"      ... and {len(explanations) - 3} more")
    
    result = {
        "package_name": features.get("package_name", "unknown"),
        "file_size_kb": features.get("file_size_kb", 0),
        "verdict": verdict,
        "adware_probability": round(prob, 4),
        "threats_found": threats_found,
        "explanations": explanations,
        "total_permissions": features.get("total_permission_count", 0),
        "dangerous_permissions": features.get("dangerous_permission_count", 0),
        "ad_sdks_detected": features.get("total_ad_sdk_indicators", 0),
        "tracking_sdks": features.get("tracking_sdk_count", 0),
    }
    
    print(f"\n{'='*60}")
    print(f"✅ SCAN COMPLETE: {filename}")
    print(f"   Verdict: {verdict}")
    print(f"   Probability: {prob:.4f}")
    print(f"{'='*60}\n")
    
    yield f"data: {json.dumps({'step': 'complete', 'progress': 100, 'message': 'Scan complete', 'result': result})}\n\n"
    
    return result


# ==================== API ENDPOINTS ====================

@app.get("/")
async def root():
    """Health check endpoint"""
    return {"status": "ok", "message": "TinyML APK Adware Detection API"}


@app.post("/api/scan/stream")
async def scan_with_stream(
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    """
    Upload and scan APK with real-time SSE progress updates.
    Returns a stream of events as the scan progresses.
    """
    # Validate file type
    if not file.filename.endswith('.apk'):
        raise HTTPException(status_code=400, detail="Only .apk files are allowed")
    
    # Create temp file to save uploaded APK
    temp_dir = tempfile.mkdtemp()
    temp_path = os.path.join(temp_dir, file.filename)
    
    # Save uploaded file first
    with open(temp_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)
    
    def generate_events():
        """Generator that yields SSE events during scanning"""
        result = None
        try:
            # Process the APK with progress events
            for event in scan_apk_with_progress(temp_path, file.filename):
                yield event
                # Parse the event to check if it's the final result
                try:
                    event_data = json.loads(event.replace("data: ", "").strip())
                    if event_data.get("step") == "complete" and "result" in event_data:
                        result = event_data["result"]
                except:
                    pass
            
            # Save to database after successful scan
            if result:
                print("💾 Saving scan result to database...")
                scan_record = ScanResult(
                    file_name=file.filename,
                    package_name=result["package_name"],
                    file_size_kb=result["file_size_kb"],
                    verdict=result["verdict"],
                    adware_probability=result["adware_probability"],
                    threats_found=result["threats_found"],
                    explanations=result["explanations"],
                    total_permissions=result["total_permissions"],
                    dangerous_permissions=result["dangerous_permissions"],
                    ad_sdks_detected=result["ad_sdks_detected"],
                    tracking_sdks=result["tracking_sdks"],
                )
                db.add(scan_record)
                db.commit()
                db.refresh(scan_record)
                print(f"   ✅ Saved to database with ID: {scan_record.id}")
                
                # Send the saved record with ID
                yield f"data: {json.dumps({'step': 'saved', 'scanResult': scan_record.to_dict()})}\n\n"
        
        except Exception as e:
            print(f"❌ ERROR during scan: {str(e)}")
            yield f"data: {json.dumps({'step': 'error', 'message': str(e)})}\n\n"
        
        finally:
            # Cleanup temp files
            shutil.rmtree(temp_dir, ignore_errors=True)
    
    return StreamingResponse(
        generate_events(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        }
    )


@app.post("/api/scan", response_model=UploadResponse)
async def upload_and_scan(
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    """Upload and scan an APK file"""
    
    # Validate file type
    if not file.filename.endswith('.apk'):
        raise HTTPException(status_code=400, detail="Only .apk files are allowed")
    
    # Create temp file to save uploaded APK
    temp_dir = tempfile.mkdtemp()
    temp_path = os.path.join(temp_dir, file.filename)
    
    try:
        # Save uploaded file
        with open(temp_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
        
        # Scan the APK
        result = scan_apk_file(temp_path)
        
        # Save to database
        scan_record = ScanResult(
            file_name=file.filename,
            package_name=result["package_name"],
            file_size_kb=result["file_size_kb"],
            verdict=result["verdict"],
            adware_probability=result["adware_probability"],
            threats_found=result["threats_found"],
            explanations=result["explanations"],
            total_permissions=result["total_permissions"],
            dangerous_permissions=result["dangerous_permissions"],
            ad_sdks_detected=result["ad_sdks_detected"],
            tracking_sdks=result["tracking_sdks"],
        )
        db.add(scan_record)
        db.commit()
        db.refresh(scan_record)
        
        return UploadResponse(
            success=True,
            message=f"APK scanned successfully: {result['verdict']}",
            scanResult=ScanResultResponse(**scan_record.to_dict())
        )
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}")
    
    finally:
        # Cleanup temp files
        shutil.rmtree(temp_dir, ignore_errors=True)


@app.get("/api/scans", response_model=List[ScanResultResponse])
async def get_scans(
    limit: int = 50,
    db: Session = Depends(get_db)
):
    """Get all scan results (most recent first)"""
    scans = db.query(ScanResult).order_by(ScanResult.created_at.desc()).limit(limit).all()
    return [ScanResultResponse(**scan.to_dict()) for scan in scans]


@app.get("/api/stats", response_model=StatsResponse)
async def get_stats(db: Session = Depends(get_db)):
    """Get dashboard statistics"""
    total_scans = db.query(ScanResult).count()
    adware_detected = db.query(ScanResult).filter(ScanResult.verdict == "ADWARE DETECTED").count()
    clean_files = db.query(ScanResult).filter(ScanResult.verdict == "CLEAN").count()
    
    detection_rate = (adware_detected / total_scans * 100) if total_scans > 0 else 0
    
    # Calculate average probability of detected adware files
    avg_probability = 0.0
    if adware_detected > 0:
        adware_scans = db.query(ScanResult).filter(ScanResult.verdict == "ADWARE DETECTED").all()
        total_prob = sum(scan.adware_probability for scan in adware_scans)
        avg_probability = total_prob / adware_detected
    
    return StatsResponse(
        totalScans=total_scans,
        adwareDetected=adware_detected,
        cleanFiles=clean_files,
        detectionRate=round(detection_rate, 1),
        avgAdwareProbability=round(avg_probability * 100, 1)  # Convert to percentage
    )


@app.get("/api/stats/weekly")
async def get_weekly_stats(db: Session = Depends(get_db)):
    """Get scan counts grouped by day of week"""
    from datetime import datetime, timedelta
    from collections import defaultdict
    
    # Get all scans from the last 7 days
    week_ago = datetime.now() - timedelta(days=7)
    scans = db.query(ScanResult).filter(ScanResult.created_at >= week_ago).all()
    
    # Initialize counts for each day
    day_names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    weekly_data = {day: {"adware": 0, "clean": 0} for day in day_names}
    
    # Count scans by day of week
    for scan in scans:
        if scan.created_at:
            day_index = scan.created_at.weekday()  # 0=Monday, 6=Sunday
            day_name = day_names[day_index]
            if scan.verdict == "ADWARE DETECTED":
                weekly_data[day_name]["adware"] += 1
            else:
                weekly_data[day_name]["clean"] += 1
    
    # Convert to list format for frontend
    result = [
        {"day": day, "adware": weekly_data[day]["adware"], "clean": weekly_data[day]["clean"]}
        for day in day_names
    ]
    
    print(f"📊 Weekly stats: {result}")
    return result


@app.get("/api/scan/{scan_id}", response_model=ScanResultResponse)
async def get_scan(scan_id: int, db: Session = Depends(get_db)):
    """Get a specific scan result by ID"""
    scan = db.query(ScanResult).filter(ScanResult.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return ScanResultResponse(**scan.to_dict())


@app.delete("/api/scans")
async def clear_scans(db: Session = Depends(get_db)):
    """Clear all scan results (for testing)"""
    db.query(ScanResult).delete()
    db.commit()
    return {"message": "All scans cleared"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
