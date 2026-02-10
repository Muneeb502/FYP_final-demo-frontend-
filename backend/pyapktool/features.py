from androguard.core.apk import APK
import re
import os
import hashlib
import numpy as np

# =====================================================
# PERMISSIONS TO CHECK (19 permissions)
# =====================================================
PERMISSIONS_LIST = [
    'android.permission.INTERNET',
    'android.permission.ACCESS_NETWORK_STATE',
    'android.permission.ACCESS_WIFI_STATE',
    'android.permission.WAKE_LOCK',
    'android.permission.VIBRATE',
    'android.permission.RECEIVE_BOOT_COMPLETED',
    'android.permission.FOREGROUND_SERVICE',
    'android.permission.SEND_SMS',
    'android.permission.READ_SMS',
    'android.permission.READ_CONTACTS',
    'android.permission.WRITE_CONTACTS',
    'android.permission.READ_PHONE_STATE',
    'android.permission.CALL_PHONE',
    'android.permission.ACCESS_FINE_LOCATION',
    'android.permission.ACCESS_COARSE_LOCATION',
    'android.permission.CAMERA',
    'android.permission.READ_EXTERNAL_STORAGE',
    'android.permission.WRITE_EXTERNAL_STORAGE',
    'android.permission.RECORD_AUDIO',
]

# Dangerous permissions for counting
DANGEROUS_PERMISSIONS = [
    'android.permission.SEND_SMS',
    'android.permission.READ_SMS',
    'android.permission.READ_CONTACTS',
    'android.permission.WRITE_CONTACTS',
    'android.permission.READ_PHONE_STATE',
    'android.permission.CALL_PHONE',
    'android.permission.ACCESS_FINE_LOCATION',
    'android.permission.ACCESS_COARSE_LOCATION',
    'android.permission.CAMERA',
    'android.permission.READ_EXTERNAL_STORAGE',
    'android.permission.WRITE_EXTERNAL_STORAGE',
    'android.permission.RECORD_AUDIO',
]

# =====================================================
# AD SDK PATTERNS
# =====================================================
AD_SDK_PATTERNS = {
    'admob': [r'com[./]google[./]android[./]gms[./]ads', r'com[./]google[./]ads'],
    'unity': [r'com[./]unity3d[./]ads', r'com[./]unity[./]ads'],
    'facebook': [r'com[./]facebook[./]ads', r'com[./]facebook[./]audiencenetwork'],
    'vungle': [r'com[./]vungle[./]'],
    'mopub': [r'com[./]mopub[./]'],
    'startapp': [r'com[./]startapp[./]'],
    'chartboost': [r'com[./]chartboost[./]'],
    'inmobi': [r'com[./]inmobi[./]'],
}

# Tracking SDK patterns
TRACKING_SDK_PATTERNS = [
    r'com[./]google[./]firebase[./]analytics',
    r'com[./]facebook[./]appevents',
    r'com[./]appsflyer[./]',
    r'com[./]adjust[./]sdk',
    r'com[./]amplitude[./]',
    r'com[./]mixpanel[./]',
    r'com[./]segment[./]',
    r'com[./]flurry[./]',
]

# Ad type patterns
AD_TYPE_PATTERNS = {
    'interstitial': [r'interstitial', r'InterstitialAd', r'fullscreen.*ad'],
    'banner': [r'banner', r'BannerAd', r'AdView'],
    'rewarded': [r'rewarded', r'RewardedAd', r'reward.*video'],
}

# =====================================================
# HELPER FUNCTIONS
# =====================================================
def sha256_file(path):
    """Compute SHA256 hash of a file"""
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            h.update(chunk)
    return h.hexdigest()


def extract_strings_from_apk(apk_obj):
    """Extract all readable strings from APK files"""
    text_blob = ''
    raw_files = apk_obj.get_files()
    
    for r in raw_files:
        try:
            data = apk_obj.get_file(r)
            if not data:
                continue
            # Extract printable ASCII strings (4+ chars)
            strings = re.findall(r"[\x20-\x7E]{4,}", data.decode('latin-1', errors='ignore'))
            text_blob += ' '.join(strings) + ' '
        except Exception:
            continue
    
    return text_blob, raw_files


def count_pattern_matches(text, patterns):
    """Count total matches for a list of regex patterns"""
    count = 0
    for pattern in patterns:
        count += len(re.findall(pattern, text, re.IGNORECASE))
    return count


def check_pattern_exists(text, patterns):
    """Check if any pattern matches in text"""
    for pattern in patterns:
        if re.search(pattern, text, re.IGNORECASE):
            return 1
    return 0


# =====================================================
# MAIN FEATURE EXTRACTION (51 features)
# =====================================================
def extract_basic_features(apk_path):
    """
    Extract all 51 features required by the model.
    Matches the columns in apk.csv (excluding label).
    """
    a = APK(apk_path)
    features = {}
    
    # -------------------------------------------------
    # BASIC INFO
    # -------------------------------------------------
    features['package_name'] = a.get_package() or ''
    features['file_size_kb'] = os.path.getsize(apk_path) // 1024
    
    version_code = a.get_androidversion_code()
    features['version_code'] = int(version_code) if version_code else 0
    
    # -------------------------------------------------
    # PERMISSIONS (19 features)
    # -------------------------------------------------
    declared = set(a.get_permissions() or [])
    
    for perm in PERMISSIONS_LIST:
        perm_name = perm.split('.')[-1]  # e.g., INTERNET
        features[f'perm_{perm_name}'] = 1 if perm in declared else 0
    
    # -------------------------------------------------
    # COMPONENT COUNTS (4 features)
    # -------------------------------------------------
    activities = a.get_activities() or []
    services = a.get_services() or []
    receivers = a.get_receivers() or []
    providers = a.get_providers() or []
    
    features['activity_count'] = len(activities)
    features['service_count'] = len(services)
    features['receiver_count'] = len(receivers)
    features['provider_count'] = len(providers)
    
    # -------------------------------------------------
    # EXTRACT STRINGS FOR ANALYSIS
    # -------------------------------------------------
    text_blob, raw_files = extract_strings_from_apk(a)
    
    # Also include activity/service/receiver names for analysis
    component_names = ' '.join(activities + services + receivers + providers)
    full_text = text_blob + ' ' + component_names
    
    # -------------------------------------------------
    # AD SDK INDICATORS (8 features + total)
    # -------------------------------------------------
    total_ad_sdk = 0
    for sdk_name, patterns in AD_SDK_PATTERNS.items():
        detected = check_pattern_exists(full_text, patterns)
        features[f'ad_sdk_{sdk_name}'] = detected
        total_ad_sdk += detected
    
    features['total_ad_sdk_indicators'] = total_ad_sdk
    
    # -------------------------------------------------
    # POPUP INDICATOR
    # -------------------------------------------------
    popup_patterns = [r'popup', r'dialog.*ad', r'AlertDialog.*ad', r'overlay.*ad']
    features['popup_indicator'] = check_pattern_exists(full_text, popup_patterns)
    
    # -------------------------------------------------
    # TRACKING SDK COUNT
    # -------------------------------------------------
    tracking_count = 0
    for pattern in TRACKING_SDK_PATTERNS:
        if re.search(pattern, full_text, re.IGNORECASE):
            tracking_count += 1
    features['tracking_sdk_count'] = tracking_count
    
    # -------------------------------------------------
    # AD TYPE COUNTS (3 features)
    # -------------------------------------------------
    features['interstitial_ad_count'] = count_pattern_matches(full_text, AD_TYPE_PATTERNS['interstitial'])
    features['banner_ad_count'] = count_pattern_matches(full_text, AD_TYPE_PATTERNS['banner'])
    features['rewarded_ad_count'] = count_pattern_matches(full_text, AD_TYPE_PATTERNS['rewarded'])
    
    # Normalize counts to reasonable range
    features['interstitial_ad_count'] = min(features['interstitial_ad_count'], 10)
    features['banner_ad_count'] = min(features['banner_ad_count'], 10)
    features['rewarded_ad_count'] = min(features['rewarded_ad_count'], 10)
    
    # -------------------------------------------------
    # BACKGROUND AD SERVICE
    # -------------------------------------------------
    bg_ad_patterns = [r'AdService', r'ad.*service', r'service.*ad']
    service_text = ' '.join(services)
    features['background_ad_service'] = check_pattern_exists(service_text, bg_ad_patterns)
    
    # -------------------------------------------------
    # AD IN NON-AD ACTIVITY
    # -------------------------------------------------
    # Check if ad SDKs appear in activities that don't have "ad" in name
    non_ad_activities = [act for act in activities if 'ad' not in act.lower()]
    ad_in_non_ad = 0
    for act in non_ad_activities:
        if any(check_pattern_exists(act, patterns) for patterns in AD_SDK_PATTERNS.values()):
            ad_in_non_ad = 1
            break
    # Also check if there are ads but main activities don't mention ads
    if total_ad_sdk > 0 and len(non_ad_activities) > len(activities) * 0.5:
        ad_in_non_ad = 1
    features['ad_in_non_ad_activity'] = ad_in_non_ad
    
    # -------------------------------------------------
    # SUSPICIOUS URLS AND IPs
    # -------------------------------------------------
    features['suspicious_url_count'] = min(len(re.findall(r'https?://[^\s<>"\']+', text_blob)), 50)
    features['hardcoded_ip_count'] = min(len(re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', text_blob)), 20)
    
    # -------------------------------------------------
    # NATIVE LIBRARIES
    # -------------------------------------------------
    native_libs = [f for f in raw_files if f.endswith('.so')]
    features['has_native_libs'] = 1 if native_libs else 0
    features['native_lib_count'] = len(native_libs)
    
    # -------------------------------------------------
    # DYNAMIC CODE LOADING
    # -------------------------------------------------
    dynamic_patterns = [
        r'DexClassLoader', r'PathClassLoader', r'dalvik[./]system[./]DexClassLoader',
        r'loadClass', r'defineClass', r'InMemoryDexClassLoader'
    ]
    features['dynamic_code_loading'] = check_pattern_exists(text_blob, dynamic_patterns)
    
    # -------------------------------------------------
    # REFLECTION USAGE
    # -------------------------------------------------
    reflection_patterns = [
        r'java[./]lang[./]reflect', r'\.invoke\(', r'getMethod\(',
        r'getDeclaredMethod', r'getField\(', r'setAccessible'
    ]
    features['reflection_usage'] = check_pattern_exists(text_blob, reflection_patterns)
    
    # -------------------------------------------------
    # OBFUSCATION DETECTION
    # -------------------------------------------------
    # Check for short class names (a, b, c, aa, ab, etc.)
    short_class_pattern = r'\b[a-z]{1,2}\.[a-z]{1,2}\.[a-z]{1,2}\b'
    short_matches = len(re.findall(short_class_pattern, text_blob))
    features['obfuscation_detected'] = 1 if short_matches > 50 else 0
    
    # -------------------------------------------------
    # STRING ENCRYPTION DETECTION
    # -------------------------------------------------
    # Look for base64-like strings or encrypted string patterns
    encrypted_patterns = [
        r'decrypt', r'cipher', r'AES', r'DES', r'Base64\.decode',
        r'[A-Za-z0-9+/]{50,}={0,2}'  # Long base64 strings
    ]
    features['string_encryption_detected'] = check_pattern_exists(text_blob, encrypted_patterns)
    
    # -------------------------------------------------
    # PERMISSION COUNTS
    # -------------------------------------------------
    dangerous_count = sum(1 for p in DANGEROUS_PERMISSIONS if p in declared)
    features['dangerous_permission_count'] = dangerous_count
    features['total_permission_count'] = len(declared)
    
    return features


# =====================================================
# CONVERT FEATURES TO VECTOR
# =====================================================
def features_to_vector(features_dict, vector_spec=None):
    """
    Convert features dictionary to numpy vector.
    Non-numeric fields like package_name are converted to 0.
    """
    if vector_spec is None:
        # Default order matching apk.csv columns
        vector_spec = [
            'package_name', 'file_size_kb', 'version_code',
            'perm_INTERNET', 'perm_ACCESS_NETWORK_STATE', 'perm_ACCESS_WIFI_STATE',
            'perm_WAKE_LOCK', 'perm_VIBRATE', 'perm_RECEIVE_BOOT_COMPLETED',
            'perm_FOREGROUND_SERVICE', 'perm_SEND_SMS', 'perm_READ_SMS',
            'perm_READ_CONTACTS', 'perm_WRITE_CONTACTS', 'perm_READ_PHONE_STATE',
            'perm_CALL_PHONE', 'perm_ACCESS_FINE_LOCATION', 'perm_ACCESS_COARSE_LOCATION',
            'perm_CAMERA', 'perm_READ_EXTERNAL_STORAGE', 'perm_WRITE_EXTERNAL_STORAGE',
            'perm_RECORD_AUDIO', 'activity_count', 'service_count', 'receiver_count',
            'provider_count', 'ad_sdk_admob', 'ad_sdk_unity', 'ad_sdk_facebook',
            'ad_sdk_vungle', 'ad_sdk_mopub', 'ad_sdk_startapp', 'ad_sdk_chartboost',
            'ad_sdk_inmobi', 'total_ad_sdk_indicators', 'popup_indicator',
            'tracking_sdk_count', 'interstitial_ad_count', 'banner_ad_count',
            'rewarded_ad_count', 'background_ad_service', 'ad_in_non_ad_activity',
            'suspicious_url_count', 'hardcoded_ip_count', 'has_native_libs',
            'native_lib_count', 'dynamic_code_loading', 'reflection_usage',
            'obfuscation_detected', 'string_encryption_detected',
            'dangerous_permission_count', 'total_permission_count'
        ]
    
    vec = []
    for k in vector_spec:
        val = features_dict.get(k, 0)
        # Convert to float, handle non-numeric gracefully (package_name -> 0)
        try:
            vec.append(float(val))
        except (ValueError, TypeError):
            vec.append(0.0)
    
    return np.array(vec, dtype=np.float32), vector_spec
