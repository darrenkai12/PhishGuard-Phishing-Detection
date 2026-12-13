from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

# Initialize SQLAlchemy database object
db = SQLAlchemy()


# =============================================
# User Table
# =============================================
class User(db.Model):
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)

    # Basic user credentials
    username = db.Column(db.String(30), unique=True, nullable=False)  # Max 30 chars, title-cased on registration
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)  # bcrypt hashed password

    # User authorization role (customer / admin)
    role = db.Column(db.String(20), default='customer', nullable=False)

    # Account activation status
    is_active = db.Column(db.Boolean, default=True)

    # Track if user has completed MFA verification at least once
    is_mfa_verified = db.Column(db.Boolean, default=False)

    # Account creation timestamp
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # MFA and OTP authentication fields
    otp_code = db.Column(db.String(10), nullable=True)           # Current valid OTP code
    otp_expiry = db.Column(db.DateTime, nullable=True)           # Timestamp when OTP expires
    otp_attempts = db.Column(db.Integer, default=0)              # Counter for failed OTP entry attempts

    # Trusted device tracking
    trusted_device_token = db.Column(db.String(255), nullable=True)  # Token saved in user's browser cookie

    # MFA method preference: 'otp' (Email OTP) or 'totp' (Google Authenticator)
    mfa_method = db.Column(db.String(10), default='otp', nullable=False)

    # TOTP secret key for Google Authenticator (Base32 encoded)
    # Generated when user enables TOTP, used to verify Authenticator codes
    totp_secret = db.Column(db.String(64), nullable=True)

    # Module 9: Personal Browser Extension REST API key (pg_live_...)
    api_token = db.Column(db.String(96), unique=True, nullable=True, index=True)

    # Database relationships
    activity_logs = db.relationship('ActivityLog', backref='user', lazy=True)
    detection_history = db.relationship('DetectionHistory', backref='user', lazy=True)
    quiz_results = db.relationship('QuizResult', backref='user', lazy=True)

    def __repr__(self):
        return '<User {}>'.format(self.username)


# =============================================
# Activity Log Table
# =============================================
class ActivityLog(db.Model):
    __tablename__ = 'activity_logs'

    id = db.Column(db.Integer, primary_key=True)

    # Foreign key link to corresponding user (nullable to support pre-auth log entries)
    # Pre-authentication events (e.g., failed login) are logged before user_id is known
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)

    # Email address of the actor — primary identifier used by the new dual-channel logger
    email = db.Column(db.String(120), nullable=True)

    # Action description identifier (e.g., login, logout, scan_email, view_history)
    action = db.Column(db.String(200), nullable=False)

    # Additional action description metadata (optional, used by legacy log_action)
    details = db.Column(db.Text, nullable=True)

    # Timestamp of the log entry
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    # User IP address for security auditing
    ip_address = db.Column(db.String(50), nullable=True)

    def __repr__(self):
        return '<ActivityLog email={} action={}>'.format(self.email, self.action)


# =============================================
# Detection History Table
# =============================================
class DetectionHistory(db.Model):
    __tablename__ = 'detection_history'

    id = db.Column(db.Integer, primary_key=True)

    # Foreign key link to corresponding user
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)

    # Email header metadata and body snippet
    email_subject = db.Column(db.String(255), nullable=True)
    email_sender = db.Column(db.String(120), nullable=True)
    email_snippet = db.Column(db.Text, nullable=True)  # First 500 characters of the email body

    # Hybrid phishing risk assessment results
    risk_score = db.Column(db.Float, nullable=False)         # Numerical risk score between 0.0 and 1.0
    risk_level = db.Column(db.String(10), nullable=False)    # Categorical classification: Low / Medium / High

    # Individual model prediction outputs (0 = legitimate, 1 = phishing)
    rf_prediction = db.Column(db.Integer, nullable=True)    # Random Forest prediction
    svm_prediction = db.Column(db.Integer, nullable=True)   # SVM prediction
    lr_prediction = db.Column(db.Integer, nullable=True)    # Logistic Regression prediction

    # Final combined system prediction verdict (0 = legitimate, 1 = phishing)
    final_prediction = db.Column(db.Integer, nullable=False)

    # JSON-serialized list of forensic & heuristic key findings (Module 7 & 8)
    forensic_notes = db.Column(db.Text, nullable=True)

    # Timestamp of the scan operation
    scanned_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return '<DetectionHistory id={} risk={}>'.format(self.id, self.risk_level)


# =============================================
# Quiz Result Table
# =============================================
class QuizResult(db.Model):
    __tablename__ = 'quiz_results'

    id = db.Column(db.Integer, primary_key=True)

    # Foreign key link to corresponding user
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)

    # Quiz score statistics
    score = db.Column(db.Integer, nullable=False)
    total_questions = db.Column(db.Integer, nullable=False)

    # JSON-serialized dictionary of user choices: {"1": 1, "2": 0, ...}
    user_answers = db.Column(db.Text, nullable=True)

    # Completion timestamp of the quiz
    completed_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return '<QuizResult user_id={} score={}/{}>'.format(
            self.user_id, self.score, self.total_questions
        )
