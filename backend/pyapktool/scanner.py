import os
import logging
import argparse
import numpy as np
import json
from pyapktool.features import extract_basic_features, features_to_vector
import tensorflow as tf
import sys
import os

# Add parent folder so pyapktool is discoverable
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

# -----------------------------
# Suppress TensorFlow logs
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '2'  # 0=all logs, 1=INFO, 2=WARNING, 3=ERROR

# Suppress Androguard DEBUG logs
logging.getLogger("androguard").setLevel(logging.WARNING)
# -----------------------------

def load_vector_spec(path):
    if not os.path.exists(path):
        return None
    return json.load(open(path))

def explain_predictions(features):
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
    
    # Native libs
    if features.get('native_lib_count', 0) > 5:
        reasons.append(f"Many native libraries ({features.get('native_lib_count')})")
    
    return reasons

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action')
    parser.add_argument('apk_path')
    parser.add_argument('--model', default='saved/model_finetuned.h5')
    parser.add_argument('--vector-spec', default='saved/vector_spec.json')
    args = parser.parse_args()

    if args.action != 'scan':
        print('Only "scan" action supported. Example: python pyapktool/scanner.py scan app.apk')
        return

    # Extract APK features
    features = extract_basic_features(args.apk_path)
    vec, vector_spec = features_to_vector(features, vector_spec=load_vector_spec(args.vector_spec))
    X = np.expand_dims(vec, 0)

    # Load model and predict
    model = tf.keras.models.load_model(args.model)
    prob = float(model.predict(X, verbose=0)[0, 0])  # verbose=0 suppresses TensorFlow predict logs

    reasons = explain_predictions(features)

    # Determine verdict
    if prob >= 0.7:
        verdict = "ADWARE DETECTED"
    elif prob >= 0.4:
        verdict = "SUSPICIOUS"
    else:
        verdict = "CLEAN"

    # Output results as JSON
    out = {
        'apk': args.apk_path,
        'package_name': features.get('package_name', 'unknown'),
        'verdict': verdict,
        'adware_probability': round(prob, 4),
        'explanations': reasons,
        'feature_summary': {
            'total_permissions': features.get('total_permission_count', 0),
            'dangerous_permissions': features.get('dangerous_permission_count', 0),
            'ad_sdks_detected': features.get('total_ad_sdk_indicators', 0),
            'tracking_sdks': features.get('tracking_sdk_count', 0),
            'file_size_kb': features.get('file_size_kb', 0),
        }
    }
    print(json.dumps(out, indent=2))

if __name__ == '__main__':
    main()
