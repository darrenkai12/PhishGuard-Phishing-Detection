from datetime import datetime, timedelta

from flask import Flask, request
from flask_bcrypt import Bcrypt
from flask_mail import Mail

from config import Config
from models.models import db

# =============================================
# Flask Application Entry Point
# Project: PhishGuard - Machine Learning Phishing Email Detection System
# =============================================

# Initialize the Bcrypt extension at the module level
# The actual app binding happens inside create_app()
bcrypt = Bcrypt()

# Initialize the Flask-Mail extension at the module level
# Used for sending OTP verification emails during MFA
mail = Mail()


def create_app():
    """
    Create and configure the Flask application instance.
    Utilizes the factory pattern for improved testing modularity.
    """
    app = Flask(__name__)

    # Load configuration parameters from the Config class
    app.config.from_object(Config)

    # Configure session lifetime for persistent sessions
    # Users remain logged in for 30 minutes of inactivity by default
    app.permanent_session_lifetime = timedelta(minutes=Config.SESSION_LIFETIME_MINUTES)

    # Jinja2 custom filter: convert UTC datetime to Malaysia Time (MYT, UTC+8)
    @app.template_filter('myt')
    def to_malaysia_time(dt, format='%Y-%m-%d %H:%M:%S'):
        """
        Convert datetime object or ISO string to Malaysia Time (UTC+8).
        """
        if not dt:
            return '—'
        if isinstance(dt, str):
            try:
                dt = datetime.fromisoformat(dt)
            except Exception:
                return dt
        # Add 8 hours to UTC
        myt_dt = dt + timedelta(hours=8)
        return myt_dt.strftime(format)

    # Initialize SQLAlchemy database mapping with this app instance
    db.init_app(app)

    # Safe idempotent schema migration for newly added nullable columns
    # (preserves existing phishing_detection.db records & works cleanly on fresh AWS EC2)
    with app.app_context():
        db.create_all()
        try:
            from sqlalchemy import text
            cols = {
                row[1]
                for row in db.session.execute(text("PRAGMA table_info(detection_history)")).fetchall()
            }
            if 'forensic_notes' not in cols:
                db.session.execute(text("ALTER TABLE detection_history ADD COLUMN forensic_notes TEXT"))
                db.session.commit()

            user_cols = {
                row[1]
                for row in db.session.execute(text("PRAGMA table_info(users)")).fetchall()
            }
            if 'api_token' not in user_cols:
                db.session.execute(text("ALTER TABLE users ADD COLUMN api_token VARCHAR(96)"))
                db.session.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_users_api_token ON users (api_token)"))
                db.session.commit()
        except Exception as mig_err:
            db.session.rollback()
            print(f"[WARN] Non-fatal schema migration check: {mig_err}")

    # Initialize the Bcrypt hashing engine with this app instance
    bcrypt.init_app(app)

    # Initialize the Flask-Mail engine with this app instance
    # Reads MAIL_SERVER, MAIL_PORT, MAIL_USE_TLS, MAIL_USERNAME, MAIL_PASSWORD from config
    mail.init_app(app)

    # =============================================
    # Register Blueprints (Routing Controllers)
    # =============================================

    from blueprints.auth import auth_bp
    app.register_blueprint(auth_bp)

    from blueprints.admin import admin_bp
    app.register_blueprint(admin_bp)

    from blueprints.dashboard import dashboard_bp
    app.register_blueprint(dashboard_bp)

    from blueprints.mfa_settings import mfa_settings_bp
    app.register_blueprint(mfa_settings_bp)

    from blueprints.detection import detection_bp
    app.register_blueprint(detection_bp)

    from blueprints.awareness import awareness_bp
    app.register_blueprint(awareness_bp)

    from blueprints.evaluation import evaluation_bp
    app.register_blueprint(evaluation_bp)

    from blueprints.forensics import forensics_bp
    app.register_blueprint(forensics_bp)

    from blueprints.url_qr import url_qr_bp
    app.register_blueprint(url_qr_bp)

    from blueprints.extension_api import extension_api_bp
    app.register_blueprint(extension_api_bp)

    # Graceful 413 Payload Too Large handler (protects AWS t3.micro 10 MB upload cap)
    @app.errorhandler(413)
    def handle_request_entity_too_large(_err):
        from flask import flash, redirect, url_for, jsonify
        if request.path.startswith('/api/'):
            return jsonify({'success': False, 'message': 'Payload exceeds maximum allowed size limit.'}), 413
        flash('Uploaded file(s) exceed the 10 MB safety limit. Please upload smaller files or fewer items.', 'danger')
        return redirect(request.referrer or url_for('forensics.index'))

    # =============================================
    # Security: Disable Browser Caching on Protected Pages
    # =============================================
    @app.after_request
    def set_cache_control_headers(response):
        """
        Enforce strict HTTP Cache-Control headers on HTML/dashboard pages.
        Ensures that when a user logs out and presses the browser's Back button,
        the browser cannot restore the cached dashboard snapshot from memory (bfcache),
        forcing a fresh server request that will be blocked and redirected to login.
        """
        if not request.path.startswith('/static'):
            response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
            response.headers['Pragma'] = 'no-cache'
            response.headers['Expires'] = '0'
        return response

    return app


# Create the Flask application instance
app = create_app()


# =============================================
# Basic Routes (Temporary Development Endpoints)
# =============================================

@app.route('/')
def index():
    """System landing home page — redirects to login."""
    from flask import redirect, url_for
    return redirect(url_for('auth.login'))


@app.route('/health')
def health_check():
    """Server health status checkpoint."""
    return {'status': 'ok', 'message': 'PhishGuard service is running correctly.'}


# =============================================
# Database Initialization Utility
# =============================================

def init_db():
    """
    Initialize the database and build all SQLAlchemy mapped tables.
    This function must be called within the application context.
    """
    with app.app_context():
        db.create_all()
        print('[INFO] Database initialized and all tables created successfully.')


# Main application entry point
if __name__ == '__main__':
    # Initialize the database schema on the first run
    init_db()

    # Launch the Flask development server
    # Debug mode is enabled for development — disable in production
    app.run(debug=True, host='0.0.0.0', port=5000)
