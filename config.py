"""
PayGuardX - Application & Security Configuration
Loads settings strictly from environment variables (.env).
"""

from __future__ import annotations

import os
from urllib.parse import quote_plus
from dotenv import load_dotenv

load_dotenv()


class Config:
    """Central configuration for Flask, MySQL, ML artifacts, and Risk Engine."""

    APP_NAME = "PayGuardX"
    FLASK_ENV = os.getenv("FLASK_ENV", "production")
    DEBUG = os.getenv("FLASK_DEBUG", "0").strip() in ("1", "true", "True")
    HOST = os.getenv("FLASK_HOST", "127.0.0.1")
    PORT = int(os.getenv("FLASK_PORT", "5000"))

    SECRET_KEY = os.getenv("FLASK_SECRET_KEY") or os.urandom(32).hex()

    # Session cookie hardening
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "0") == "1"

    # MySQL configuration (no silent SQLite fallback)
    DB_DRIVER = os.getenv("DB_DRIVER", "pymysql")
    DB_HOST = os.getenv("DB_HOST", "127.0.0.1")
    DB_PORT = int(os.getenv("DB_PORT", "3306"))
    DB_NAME = os.getenv("DB_NAME", "payguardx_db")
    DB_USER = os.getenv("DB_USER", "payguardx_user")
    DB_PASSWORD = os.getenv("DB_PASSWORD", "")

    @classmethod
    def get_database_uri(cls) -> str:
        override_uri = os.getenv("DATABASE_URL")
        if override_uri:
            return override_uri
        user_q = quote_plus(cls.DB_USER)
        pwd_q = quote_plus(cls.DB_PASSWORD)
        return (
            f"mysql+{cls.DB_DRIVER}://{user_q}:{pwd_q}"
            f"@{cls.DB_HOST}:{cls.DB_PORT}/{cls.DB_NAME}?charset=utf8mb4"
        )

    # Timezone & Analysis Snapshot Settings
    APP_TIMEZONE = os.getenv("APP_TIMEZONE", "Asia/Kolkata")
    ANALYSIS_SNAPSHOT_TTL_SEC = int(os.getenv("ANALYSIS_SNAPSHOT_TTL_SEC", "300"))

    # Reverse Geocoding (configurable, privacy-conscious)
    REVERSE_GEOCODE_ENABLED = os.getenv("REVERSE_GEOCODE_ENABLED", "1").strip() in ("1", "true", "True")
    REVERSE_GEOCODE_URL = os.getenv("REVERSE_GEOCODE_URL", "https://nominatim.openstreetmap.org/reverse")
    REVERSE_GEOCODE_USER_AGENT = os.getenv("REVERSE_GEOCODE_USER_AGENT", "PayGuardX-Academic-FraudDetection/1.0")
    REVERSE_GEOCODE_TIMEOUT_SEC = float(os.getenv("REVERSE_GEOCODE_TIMEOUT_SEC", "3.0"))
    REVERSE_GEOCODE_CACHE_TTL_SEC = int(os.getenv("REVERSE_GEOCODE_CACHE_TTL_SEC", "1800"))

    # Developer Testing Flag (route still requires authenticated DEVELOPER role)
    ENABLE_DEV_TESTING = os.getenv("ENABLE_DEV_TESTING", "0").strip() in ("1", "true", "True")

    # Security & Verification limits
    OTP_EXPIRY_SECONDS = int(os.getenv("OTP_EXPIRY_SECONDS", "300"))
    OTP_MAX_ATTEMPTS = int(os.getenv("OTP_MAX_ATTEMPTS", "3"))
    LOGIN_MAX_ATTEMPTS = int(os.getenv("LOGIN_MAX_ATTEMPTS", "5"))
    LOGIN_LOCKOUT_SECONDS = int(os.getenv("LOGIN_LOCKOUT_SECONDS", "300"))

    # ML Artifact Paths (20-feature PaySim pipeline)
    BASE_DIR = os.path.abspath(os.path.dirname(__file__))
    MODELS_DIR = os.path.join(BASE_DIR, "models")
    XGB_MODEL_PATH = os.path.join(MODELS_DIR, "xgb_model.pkl")
    XGB_CALIBRATOR_PATH = os.path.join(MODELS_DIR, "xgb_calibrator.pkl")
    ISO_FOREST_PATH = os.path.join(MODELS_DIR, "iso_forest.pkl")
    SCALER_PATH = os.path.join(MODELS_DIR, "scaler.pkl")
    FEATURE_CONFIG_PATH = os.path.join(MODELS_DIR, "feature_config.json")
    MODEL_METRICS_PATH = os.path.join(MODELS_DIR, "model_metrics.json")

    # Risk Engine Thresholds (0-100)
    RISK_LOW_MAX = 29
    RISK_MEDIUM_MAX = 59
    RISK_HIGH_MAX = 79

    # Developer Testing ONLY: Reference City Coordinates for controlled simulation.
    # NEVER used as a fallback for normal customer GPS collection.
    SIMULATED_LOCATIONS = {
        "Karimnagar, Telangana": {"city": "Karimnagar", "state": "Telangana", "country": "India", "lat": 18.4386, "lng": 79.1288},
        "Hyderabad, Telangana": {"city": "Hyderabad", "state": "Telangana", "country": "India", "lat": 17.3850, "lng": 78.4867},
        "Warangal, Telangana": {"city": "Warangal", "state": "Telangana", "country": "India", "lat": 17.9689, "lng": 79.5941},
        "Bengaluru, Karnataka": {"city": "Bengaluru", "state": "Karnataka", "country": "India", "lat": 12.9716, "lng": 77.5946},
        "Mumbai, Maharashtra": {"city": "Mumbai", "state": "Maharashtra", "country": "India", "lat": 19.0760, "lng": 72.8777},
        "Chennai, Tamil Nadu": {"city": "Chennai", "state": "Tamil Nadu", "country": "India", "lat": 13.0827, "lng": 80.2707},
        "Delhi, NCR": {"city": "Delhi", "state": "Delhi", "country": "India", "lat": 28.6139, "lng": 77.2090},
        "Kolkata, West Bengal": {"city": "Kolkata", "state": "West Bengal", "country": "India", "lat": 22.5726, "lng": 88.3639},
        "Pune, Maharashtra": {"city": "Pune", "state": "Maharashtra", "country": "India", "lat": 18.5204, "lng": 73.8567},
        "London, UK": {"city": "London", "state": "England", "country": "United Kingdom", "lat": 51.5072, "lng": -0.1276},
        "New York, USA": {"city": "New York", "state": "New York", "country": "United States", "lat": 40.7128, "lng": -74.0060},
        "Singapore": {"city": "Singapore", "state": "Singapore", "country": "Singapore", "lat": 1.3521, "lng": 103.8198},
    }
