import os
from datetime import datetime

from models.models import db, ActivityLog

# =====================================================================
# Activity Logging Utility
# Dual-Channel Logger: writes to both SQLite database AND a flat log file.
# Log file location: logs/system.log (relative to the project root)
# =====================================================================

# Resolve the absolute path to the logs directory
# os.path.abspath(__file__) gives the full path to this utility file
# We navigate two levels up (utils/ -> project root) then into logs/
_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
_LOG_FILE_PATH = os.path.join(_PROJECT_ROOT, 'logs', 'system.log')


def _ensure_log_directory_exists():
    """
    Create the logs/ directory if it does not already exist.
    This prevents FileNotFoundError when writing the first log entry.
    """
    log_dir = os.path.dirname(_LOG_FILE_PATH)
    if not os.path.exists(log_dir):
        os.makedirs(log_dir)


def _write_to_log_file(email, action, ip_address, timestamp_str):
    """
    Append a single structured line to the flat text log file.
    Format: [TIMESTAMP] | EMAIL | ACTION | IP_ADDRESS
    Each call appends one line — the file grows chronologically.
    """
    # Ensure the logs directory exists before attempting to write
    _ensure_log_directory_exists()

    # Build the formatted log line in a readable pipe-delimited format
    log_line = '[{}] | EMAIL: {} | ACTION: {} | IP: {}\n'.format(
        timestamp_str,
        email,
        action,
        ip_address
    )

    # Append the log line to the file (mode 'a' = append, not overwrite)
    try:
        with open(_LOG_FILE_PATH, 'a', encoding='utf-8') as log_file:
            log_file.write(log_line)
    except Exception as file_error:
        # If file writing fails, print a warning but do not crash the application
        print('[WARNING] Could not write to log file: {}'.format(file_error))


# ======================================================================
# PRIMARY FUNCTION: log_action_by_email
# ======================================================================
def log_action_by_email(email, action, ip_address=None):
    """
    Dual-channel activity logger — writes to both the SQLite database and
    the flat text log file simultaneously.

    Parameters:
        email      (str) - The email address of the user performing the action
        action     (str) - A short description of the action performed
        ip_address (str) - The remote IP address of the request (optional)
    """
    # Normalize inputs to avoid None values breaking the log format
    if email is None:
        email = 'unknown'
    if ip_address is None:
        ip_address = '0.0.0.0'

    # Get the current UTC timestamp as a formatted string for the log file
    now = datetime.utcnow()
    timestamp_str = now.strftime('%Y-%m-%d %H:%M:%S UTC')

    # ---- Channel 1: Write to the SQLite activity_logs table ----
    try:
        new_log_entry = ActivityLog()
        new_log_entry.email = email           # Use the new email column (added to model)
        new_log_entry.action = action
        new_log_entry.ip_address = ip_address
        new_log_entry.timestamp = now

        # Resolve user_id if this email corresponds to a registered user
        from models.models import User
        user_match = User.query.filter_by(email=email).first()
        new_log_entry.user_id = user_match.id if user_match else None

        db.session.add(new_log_entry)
        db.session.commit()
    except Exception as db_error:
        # Roll back the session to prevent a broken transaction state
        db.session.rollback()
        print('[WARNING] Activity log DB write failed: {}'.format(db_error))

    # ---- Channel 2: Write to the flat text log file ----
    _write_to_log_file(email, action, ip_address, timestamp_str)


# ======================================================================
# LEGACY FUNCTION: log_action (retained for backward compatibility)
# Used by any existing code that logs by user_id
# ======================================================================
def log_action(user_id, action, details=None):
    """
    Legacy user-ID-based activity logger.
    Retained for backward compatibility with existing code.
    Writes only to the database (original behavior).

    Parameters:
        user_id (int)  - The database ID of the user performing the action
        action  (str)  - Action identifier (e.g., 'login', 'scan_email')
        details (str)  - Extra descriptive details (optional)
    """
    now = datetime.utcnow()

    try:
        new_log = ActivityLog()
        new_log.user_id = user_id
        new_log.action = action
        new_log.details = details
        new_log.ip_address = '0.0.0.0'
        new_log.timestamp = now

        db.session.add(new_log)
        db.session.commit()
    except Exception as db_error:
        db.session.rollback()
        print('[WARNING] Legacy log_action DB write failed: {}'.format(db_error))


# ======================================================================
# QUERY FUNCTIONS: Retrieve logs for display in dashboards
# ======================================================================
def get_user_logs(user_id, limit=50):
    """
    Retrieve recent activity logs for a specific user by their database ID.
    Returns the most recent records first, capped at the specified limit.
    """
    logs = ActivityLog.query.filter_by(user_id=user_id).order_by(
        ActivityLog.timestamp.desc()
    ).limit(limit).all()
    return logs


def get_all_logs_for_admin(limit=200):
    """
    Retrieve all activity log entries for admin panel display.
    Returns records ordered by most recent first, capped at the specified limit.
    """
    all_logs = ActivityLog.query.order_by(
        ActivityLog.timestamp.desc()
    ).limit(limit).all()
    return all_logs
