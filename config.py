import os
import secrets

# Basic Project Configuration
BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def _load_dotenv(dotenv_path):
    """Load simple KEY=VALUE pairs from .env if present (no extra dependency required)."""
    if not os.path.exists(dotenv_path):
        return
    try:
        with open(dotenv_path, 'r', encoding='utf-8') as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith('#') or '=' not in line:
                    continue
                key, val = line.split('=', 1)
                key = key.strip()
                val = val.strip().strip('"').strip("'")
                if key and key not in os.environ:
                    os.environ[key] = val
    except OSError:
        pass


_load_dotenv(os.path.join(BASE_DIR, '.env'))


class Config:
    # Flask secret key for session encryption & HMAC signing (set SECRET_KEY in .env)
    SECRET_KEY = os.environ.get('SECRET_KEY') or secrets.token_hex(32)

    # SQLite Database URI configuration
    SQLALCHEMY_DATABASE_URI = 'sqlite:///' + os.path.join(BASE_DIR, 'phishing_detection.db')
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Session security settings
    # httponly=True prevents JavaScript from reading the session cookie
    # samesite='Lax' mitigates cross-site request forgery (CSRF) attacks
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'

    # OTP settings for Multi-Factor Authentication
    OTP_EXPIRY_SECONDS = 300      # OTP valid duration: 300 seconds (5 minutes)
    OTP_MAX_ATTEMPTS = 3          # Maximum failed attempts: 3

    # Session configuration
    SESSION_LIFETIME_MINUTES = 30

    # Trusted device cookie validity period (in days)
    TRUSTED_DEVICE_DAYS = 30

    # Email SMTP configuration (set MAIL_USERNAME & MAIL_PASSWORD in .env)
    # When omitted, OTP codes safely fall back to console output in utils/otp_helper.py.
    MAIL_SERVER = os.environ.get('MAIL_SERVER', 'smtp.gmail.com')
    MAIL_PORT = int(os.environ.get('MAIL_PORT', 587))
    MAIL_USE_TLS = os.environ.get('MAIL_USE_TLS', 'true').lower() in ('1', 'true', 'yes')
    MAIL_USERNAME = os.environ.get('MAIL_USERNAME', '')
    MAIL_PASSWORD = os.environ.get('MAIL_PASSWORD', '')

    # Machine learning model storage path
    MODEL_DIR = os.path.join(BASE_DIR, 'ml_models')

    # Dataset storage path
    DATASET_DIR = os.path.join(BASE_DIR, 'datasets')

    # Phishing detection risk thresholds
    RISK_LOW_MAX = 0.35           # Risk score 0.00 to 0.35 -> Low Risk
    RISK_MEDIUM_MAX = 0.65        # Risk score 0.35 to 0.65 -> Medium Risk
                                  # Risk score 0.65 to 1.00 -> High Risk

    # Upload size cap (10 MB) to protect server memory & disk
    MAX_CONTENT_LENGTH = 10 * 1024 * 1024
