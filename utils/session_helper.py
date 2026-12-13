import secrets
from datetime import datetime, timedelta
from flask import request

# =============================================
# Session and Trusted Device Management Utilities
# =============================================


def generate_device_token():
    """
    Generate a random trusted device token.
    Uses secrets module for cryptographic safety.
    """
    # Generate a 32-byte random hexadecimal string
    token = secrets.token_hex(32)
    return token


def set_trusted_device_cookie(response, token, days=30):
    """
    Write trusted device token into a cookie.
    Parameters:
        response - Flask response object
        token - Device token string
        days - Number of days the cookie should remain valid
    """
    # Calculate expiry time in seconds
    expiry_seconds = days * 24 * 60 * 60

    response.set_cookie(
        'trusted_device',   # Cookie name
        token,              # Cookie value
        max_age=expiry_seconds,
        httponly=True,      # Prevent client-side JS from accessing cookie
        secure=False        # Set to False for local development, True for production
    )
    return response


def get_trusted_device_token_from_cookie():
    """
    Read trusted device token from the request cookie.
    """
    token = request.cookies.get('trusted_device')
    return token


def is_device_trusted(user, cookie_token):
    """
    Check if the current device is trusted.
    Compares the token in the cookie with the one stored in the database.
    """
    if cookie_token is None:
        return False
    if user.trusted_device_token is None:
        return False

    # Directly compare the two tokens
    if user.trusted_device_token == cookie_token:
        return True
    else:
        return False


# =============================================
# Session Helper Functions
# =============================================

def create_user_session(session_obj, user):
    """
    Write user information into session after successful login.
    Parameters:
        session_obj - Flask session object
        user - User model instance
    """
    session_obj['user_id'] = user.id
    session_obj['username'] = user.username
    session_obj['role'] = user.role
    session_obj['login_time'] = datetime.utcnow().isoformat()
    session_obj['is_authenticated'] = True


def clear_user_session(session_obj):
    """
    Clear session data during logout.
    """
    session_obj.clear()


def check_session_valid(session_obj, timeout_minutes=30):
    """
    Check if the session is still within its validity period.
    """
    # Check if the user is authenticated
    if not session_obj.get('is_authenticated'):
        return False

    # Check the login timestamp
    login_time_str = session_obj.get('login_time')
    if login_time_str is None:
        return False

    login_time = datetime.fromisoformat(login_time_str)
    current_time = datetime.utcnow()
    time_diff = current_time - login_time

    # Session expires if the time difference exceeds the timeout limit
    if time_diff > timedelta(minutes=timeout_minutes):
        return False

    return True
