import re
import secrets
from datetime import datetime, timedelta

from flask import Blueprint, render_template, request, redirect, url_for, session, flash, make_response
from flask_bcrypt import Bcrypt

from models.models import db, User
from utils.otp_helper import generate_otp, send_otp_email
from utils.totp_helper import verify_totp_code
from utils.activity_logger import log_action_by_email

# =====================================================================
# Authentication & Identity Blueprint
# Handles: User Registration, Login (Phase 1), MFA Verification (Phase 2),
#          Trusted Device Management, Password Reset, and Profile Management.
# Routes prefix: /auth
# =====================================================================

# Create the blueprint object with the URL prefix /auth
auth_bp = Blueprint('auth', __name__, url_prefix='/auth')

# Initialize the bcrypt hashing engine (shared with the app instance)
bcrypt = Bcrypt()


# ------------------------------------------------------------------
# Helper: Validate email address format using a strict regex pattern
# ------------------------------------------------------------------
def is_valid_email(email_string):
    """
    Check whether the provided string is a structurally valid email address.
    Uses a standard regex pattern recommended for academic-level validation.
    Returns True if valid, False otherwise.
    """
    # Standard RFC-compliant email validation pattern
    email_pattern = re.compile(r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$')
    if email_pattern.match(email_string):
        return True
    return False


# ------------------------------------------------------------------
# Helper: Check whether a password meets the strength requirements
# ------------------------------------------------------------------
def is_strong_password(password_string):
    """
    Enforce a minimum password strength policy:
    - At least 8 characters in length
    - Contains at least one uppercase letter
    - Contains at least one digit
    Returns (True, '') if strong, or (False, error_message) if weak.
    """
    if len(password_string) < 8:
        return False, 'Password must be at least 8 characters long.'

    # Check for at least one uppercase letter
    has_uppercase = False
    for char in password_string:
        if char.isupper():
            has_uppercase = True
            break

    if not has_uppercase:
        return False, 'Password must contain at least one uppercase letter.'

    # Check for at least one numeric digit
    has_digit = False
    for char in password_string:
        if char.isdigit():
            has_digit = True
            break

    if not has_digit:
        return False, 'Password must contain at least one numeric digit.'

    return True, ''


# ======================================================================
# ROUTE 1: /auth/register — User Registration with Bcrypt Hashing
# ======================================================================
@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    """
    Registration endpoint.
    GET  — Renders the registration form.
    POST — Validates input, hashes password with bcrypt, creates user record.
    """
    if request.method == 'GET':
        # Simply render the blank registration form
        return render_template('auth/register.html')

    # --- POST: Process the submitted registration form ---

    # Extract form fields from the submitted POST body
    input_email = request.form.get('email', '').strip().lower()
    input_username = request.form.get('username', '').strip()
    input_password = request.form.get('password', '')
    input_confirm = request.form.get('confirm_password', '')

    # Role is hardcoded to 'customer' for all public self-registrations.
    # Administrators can only be created from within the Admin Dashboard (Phase 3).
    assigned_role = 'customer'

    # Step 1: Validate that the email field is not empty
    if not input_email:
        flash('Email address is required.', 'danger')
        return render_template('auth/register.html')

    # Step 2: Validate email format using the regex helper
    if not is_valid_email(input_email):
        flash('Please enter a valid email address format.', 'danger')
        return render_template('auth/register.html')

    # Step 2b: Validate the username field
    if not input_username:
        flash('Full name is required.', 'danger')
        return render_template('auth/register.html')

    # Enforce minimum 3 character limit on the username
    if len(input_username) < 3:
        flash('Full name must be at least 3 characters long.', 'danger')
        return render_template('auth/register.html')

    # Enforce max 30 character limit on the username
    if len(input_username) > 30:
        flash('Full name must not exceed 30 characters.', 'danger')
        return render_template('auth/register.html')

    # Enforce letters and spaces only — no digits or special characters allowed
    username_pattern = re.compile(r'^[A-Za-z\s]+$')
    if not username_pattern.match(input_username):
        flash('Full name must contain letters and spaces only. No numbers or special characters.', 'danger')
        return render_template('auth/register.html')

    # Apply Title Case normalization: every word\'s first letter is capitalized before saving
    normalized_username = input_username.title()

    # Step 3: Validate that the password meets strength requirements
    password_ok, password_error = is_strong_password(input_password)
    if not password_ok:
        flash(password_error, 'danger')
        return render_template('auth/register.html')

    # Step 4: Ensure both password fields match exactly
    if input_password != input_confirm:
        flash('Passwords do not match. Please re-enter.', 'danger')
        return render_template('auth/register.html')

    # Step 6: Check whether this email is already registered in the database
    existing_user = User.query.filter_by(email=input_email).first()
    if existing_user is not None:
        flash('This email address is already registered. Please log in instead.', 'warning')
        return render_template('auth/register.html')

    # Step 7: Generate a secure bcrypt password hash
    # bcrypt internally generates and embeds a unique salt per call
    raw_password_bytes = input_password.encode('utf-8')
    password_hash = bcrypt.generate_password_hash(raw_password_bytes).decode('utf-8')

    # Step 8: Build the new User record and commit it to the database
    new_user = User()
    new_user.username = normalized_username  # Title-cased, validated display name
    new_user.email = input_email
    new_user.password_hash = password_hash
    new_user.role = assigned_role  # Always 'customer' for public self-registration
    new_user.is_active = True
    new_user.is_mfa_verified = False
    new_user.created_at = datetime.utcnow()

    try:
        db.session.add(new_user)
        db.session.commit()
    except Exception as db_error:
        db.session.rollback()
        flash('A database error occurred during registration. Please try again.', 'danger')
        print('[ERROR] Registration DB commit failed: {}'.format(db_error))
        return render_template('auth/register.html')

    # Step 9: Write the registration event to both the activity log DB and the log file
    client_ip = request.remote_addr
    log_action_by_email(input_email, 'User Registered - Customer', client_ip)

    flash('Account registered successfully. Please log in.', 'success')
    return redirect(url_for('auth.login'))


# ======================================================================
# ROUTE 2: /auth/login — Phase 1 Credential Verification
# ======================================================================
@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    """
    Login Phase 1 endpoint.
    GET  — Renders the login form.
    POST — Verifies email and bcrypt-hashed password. On success, generates
           a 6-digit OTP, stores it in the server-side session, and redirects
           the user to the MFA verification page.
    """
    if request.method == 'GET':
        return render_template('auth/login.html')

    # --- POST: Validate submitted credentials ---

    input_email = request.form.get('email', '').strip().lower()
    input_password = request.form.get('password', '')
    client_ip = request.remote_addr

    # Step 1: Verify the email field is not empty
    if not input_email or not input_password:
        flash('Email and password are both required.', 'danger')
        log_action_by_email(input_email or 'unknown', 'Login Failed - Empty Fields', client_ip)
        return render_template('auth/login.html')

    # Step 2: Look up the user record by email address
    user_record = User.query.filter_by(email=input_email).first()

    # Step 3: If no user was found, deny access immediately
    if user_record is None:
        flash('Invalid email or password. Please try again.', 'danger')
        log_action_by_email(input_email, 'Login Failed - Email Not Found', client_ip)
        return render_template('auth/login.html')

    # Step 4: Check whether the account has been disabled by an administrator
    if not user_record.is_active:
        flash('Your account has been suspended. Please contact support.', 'danger')
        log_action_by_email(input_email, 'Login Failed - Account Suspended', client_ip)
        return render_template('auth/login.html')

    # Step 5: Verify the submitted password against the stored bcrypt hash
    # bcrypt.check_password_hash handles the salt extraction and comparison internally
    password_bytes = input_password.encode('utf-8')
    password_matches = bcrypt.check_password_hash(user_record.password_hash, password_bytes)

    if not password_matches:
        flash('Invalid email or password. Please try again.', 'danger')
        log_action_by_email(input_email, 'Login Failed - Wrong Password', client_ip)
        return render_template('auth/login.html')

    # Step 6: Password is correct — check if this is a trusted device
    # Read the trusted_device cookie from the incoming request
    incoming_device_token = request.cookies.get('trusted_device', None)

    if incoming_device_token is not None and user_record.trusted_device_token is not None:
        # Compare the cookie value against the stored device token in the database
        if incoming_device_token == user_record.trusted_device_token:
            # Trusted device found — skip MFA and grant full session access directly
            session.clear()
            session['user_id'] = user_record.id
            session['email'] = user_record.email
            session['username'] = user_record.username
            session['role'] = user_record.role
            session['login_time'] = datetime.utcnow().isoformat()
            session['is_authenticated'] = True
            session.permanent = True

            log_action_by_email(input_email, 'Login Successful - Trusted Device Bypass', client_ip)
            flash('Welcome back! Trusted device recognized.', 'success')

            # Redirect to the correct dashboard based on the 3-tier role hierarchy:
            #   admin  -> admin surveillance dashboard (full privileges)
            #   staff  -> admin surveillance dashboard (read-only, no provisioning)
            #   customer -> personal customer control hub
            if user_record.role == 'admin':
                return redirect(url_for('admin.admin_dashboard'))
            elif user_record.role == 'staff':
                return redirect(url_for('admin.admin_dashboard'))
            else:
                # Default: 'customer' role goes to the customer dashboard
                return redirect(url_for('dashboard.customer_dashboard'))

    # Step 7: No trusted device found — proceed with MFA flow
    # Branch based on the user's configured MFA method

    if user_record.mfa_method == 'totp' and user_record.totp_secret:
        # ---- TOTP Flow (Google Authenticator) ----
        # No OTP generation needed — the Authenticator app generates codes independently
        session.clear()
        session['mfa_pending_email'] = input_email
        session['mfa_pending_user_id'] = user_record.id
        session['mfa_method'] = 'totp'
        session['mfa_otp_attempts'] = 0

        log_action_by_email(input_email, 'Login Phase 1 Passed - TOTP Verification Pending', client_ip)
        return redirect(url_for('auth.mfa_totp'))

    else:
        # ---- Email OTP Flow (Default) ----
        # Generate a 6-digit one-time passcode using the OTP helper
        otp_code = generate_otp(length=6)

        # Send OTP via email using Flask-Mail (also prints to console for development)
        from app import mail as flask_mail
        send_otp_email(input_email, otp_code, mail=flask_mail)

        # Print the OTP to the terminal console for development debugging
        import sys as _sys
        _line = '=' * 60
        _otp_lines = [
            '',
            _line,
            '[PHISHGUARD MFA] OTP dispatched to  : {}'.format(input_email),
            '[PHISHGUARD MFA] One-Time Passcode  : {}'.format(otp_code),
            '[PHISHGUARD MFA] Valid for          : 5 minutes',
            _line,
            '',
        ]
        try:
            for _line_str in _otp_lines:
                _sys.__stderr__.write(_line_str + '\n')
            _sys.__stderr__.flush()
        except Exception:
            pass

        # --- Development Aid: Write OTP to log files so it is always findable ---
        import os as _os
        _log_dir = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), '..', 'logs')
        _otp_file = _os.path.join(_log_dir, 'current_otp.txt')
        try:
            with open(_otp_file, 'w', encoding='utf-8') as _f:
                _f.write('============================================================\n')
                _f.write('PhishGuard MFA — One-Time Passcode (Development Mode)\n')
                _f.write('============================================================\n')
                _f.write('Email   : {}\n'.format(input_email))
                _f.write('OTP Code: {}\n'.format(otp_code))
                _f.write('Valid   : 5 minutes from login\n')
                _f.write('============================================================\n')
        except Exception as _file_err:
            print('[WARNING] Could not write OTP debug file: {}'.format(_file_err), flush=True)

        # Store MFA state data in the server-side session
        session.clear()
        session['mfa_pending_email'] = input_email
        session['mfa_pending_user_id'] = user_record.id
        session['mfa_method'] = 'otp'
        session['mfa_otp_code'] = otp_code
        session['mfa_otp_attempts'] = 0
        # Calculate the exact expiry timestamp (current UTC time + 5 minutes)
        expiry_time = datetime.utcnow() + timedelta(seconds=300)
        session['mfa_otp_expiry'] = expiry_time.isoformat()
        session['mfa_last_resend_time'] = datetime.utcnow().isoformat()

        log_action_by_email(input_email, 'Login Phase 1 Passed - OTP Dispatched', client_ip)
        return redirect(url_for('auth.mfa_verify'))


# ======================================================================
# ROUTE 3: /auth/mfa — Phase 2 MFA Token Verification
# ======================================================================
@auth_bp.route('/mfa', methods=['GET', 'POST'])
def mfa_verify():
    """
    MFA Phase 2 endpoint.
    GET  — Renders the MFA code entry page with remaining attempts.
    POST — Validates the submitted OTP against the session-stored code,
           checking both the expiry time and the failed attempt counter.
    """
    # Guard: If no MFA session is active, redirect the user back to login
    if 'mfa_pending_email' not in session:
        flash('No active authentication session. Please log in first.', 'warning')
        return redirect(url_for('auth.login'))

    # Read MFA state from the session
    pending_email = session.get('mfa_pending_email')
    otp_attempts = session.get('mfa_otp_attempts', 0)
    remaining_attempts = 3 - otp_attempts
    client_ip = request.remote_addr

    if request.method == 'GET':
        # Compute remaining 60-second resend cooldown
        last_resend = session.get('mfa_last_resend_time')
        cooldown_seconds = 0
        if last_resend:
            diff = (datetime.utcnow() - datetime.fromisoformat(last_resend)).total_seconds()
            if diff < 60:
                cooldown_seconds = int(60 - diff)
        # Render the MFA page, passing remaining attempts and cooldown seconds for display
        return render_template('auth/mfa.html', remaining_attempts=remaining_attempts, masked_email=pending_email, cooldown_seconds=cooldown_seconds)

    # --- POST: Process the submitted OTP code ---
    submitted_otp = request.form.get('otp_code', '').strip()

    # Step 1: Check whether the OTP has expired
    otp_expiry_str = session.get('mfa_otp_expiry', '')
    try:
        otp_expiry_time = datetime.fromisoformat(otp_expiry_str)
    except ValueError:
        # If the expiry string is malformed, invalidate the session immediately
        session.clear()
        flash('Session error detected. Please log in again.', 'danger')
        return redirect(url_for('auth.login'))

    current_time = datetime.utcnow()

    if current_time > otp_expiry_time:
        # OTP has expired — wipe all MFA session data and deny access
        log_action_by_email(pending_email, 'MFA Failed - OTP Expired', client_ip)
        session.clear()
        flash('MFA Token Expired. Please log in again to receive a new passcode.', 'danger')
        return redirect(url_for('auth.login'))

    # Step 2: Check whether the maximum attempt limit has already been reached
    if otp_attempts >= 3:
        log_action_by_email(pending_email, 'MFA Failed - Maximum Attempts Exceeded', client_ip)
        session.clear()
        flash('Maximum MFA attempts exceeded. Please log in again.', 'danger')
        return redirect(url_for('auth.login'))

    # Step 3: Verify whether the submitted code matches the session-stored OTP
    stored_otp = session.get('mfa_otp_code', '')

    if submitted_otp != stored_otp:
        # Increment the failed attempt counter in the session
        session['mfa_otp_attempts'] = otp_attempts + 1
        new_remaining = 3 - session['mfa_otp_attempts']

        if new_remaining <= 0:
            # Final failed attempt — clear session and block the user
            log_action_by_email(pending_email, 'MFA Failed - Maximum Attempts Exceeded', client_ip)
            session.clear()
            flash('Maximum MFA attempts exceeded. Please log in again.', 'danger')
            return redirect(url_for('auth.login'))

        log_action_by_email(pending_email, 'MFA Failed - Wrong OTP Entered', client_ip)
        flash('Incorrect passcode. You have {} attempt(s) remaining.'.format(new_remaining), 'danger')
        return render_template('auth/mfa.html', remaining_attempts=new_remaining, masked_email=pending_email)

    # Step 4: OTP is correct and within the time window — grant full access
    # Retrieve the full user record from the database using the stored user ID
    pending_user_id = session.get('mfa_pending_user_id')
    user_record = User.query.get(pending_user_id)

    if user_record is None:
        session.clear()
        flash('User account not found. Please register or contact support.', 'danger')
        return redirect(url_for('auth.login'))

    # Step 5: Build the full authenticated session with user identity and role
    session.clear()
    session['user_id'] = user_record.id
    session['email'] = user_record.email
    session['username'] = user_record.username  # Title-cased display name for dashboard greeting
    session['role'] = user_record.role
    session['login_time'] = datetime.utcnow().isoformat()
    session['is_authenticated'] = True
    session.permanent = True  # Apply the PERMANENT_SESSION_LIFETIME from config

    # Step 6: Handle the trusted device option
    # Check whether the user checked the "Trust this device" checkbox
    trust_device_checked = request.form.get('trust_device', None)

    # Determine the correct redirect URL based on the 3-tier role hierarchy:
    #   admin   -> admin surveillance dashboard (full system privileges)
    #   staff   -> admin surveillance dashboard (analytics and audit access only)
    #   customer -> personal customer control hub
    if user_record.role == 'admin':
        target_url = url_for('admin.admin_dashboard')
    elif user_record.role == 'staff':
        target_url = url_for('admin.admin_dashboard')
    else:
        # Default: 'customer' role is directed to their personal dashboard
        target_url = url_for('dashboard.customer_dashboard')

    response = make_response(redirect(target_url))

    if trust_device_checked is not None:
        # Generate a cryptographically secure unique device token
        new_device_token = secrets.token_hex(32)

        # Persist the device token to the user's database row
        user_record.trusted_device_token = new_device_token
        try:
            db.session.commit()
        except Exception as db_err:
            db.session.rollback()
            print('[ERROR] Failed to save trusted device token: {}'.format(db_err))

        # Drop the device token as a secure, HTTP-only cookie on the client browser
        # Max age is set to 30 days (in seconds: 30 * 24 * 60 * 60 = 2592000)
        cookie_max_age = 30 * 24 * 60 * 60
        response.set_cookie(
            'trusted_device',
            value=new_device_token,
            max_age=cookie_max_age,
            httponly=True,   # Prevents JavaScript from reading this cookie
            secure=False,    # Set to True in production (requires HTTPS)
            samesite='Lax'   # Mitigates CSRF risk
        )

    log_action_by_email(user_record.email, 'MFA Verified - Login Successful', client_ip)
    flash('Authentication successful. Welcome to PhishGuard.', 'success')
    return response


# ======================================================================
# ROUTE 3.1: /auth/resend-mfa-otp - Resend Login MFA OTP (60s Cooldown)
# ======================================================================
@auth_bp.route('/resend-mfa-otp', methods=['POST'])
def resend_mfa_otp():
    """
    Resend login Email OTP with a strict 60-second cooldown between requests.
    """
    if 'mfa_pending_email' not in session:
        flash('No active authentication session. Please log in first.', 'warning')
        return redirect(url_for('auth.login'))

    pending_email = session.get('mfa_pending_email')
    client_ip = request.remote_addr

    # 1. Enforce 60-second resend cooldown
    last_resend = session.get('mfa_last_resend_time')
    if last_resend:
        diff = (datetime.utcnow() - datetime.fromisoformat(last_resend)).total_seconds()
        if diff < 60:
            remaining_wait = int(60 - diff)
            flash('Please wait {} second(s) before requesting a new passcode.'.format(remaining_wait), 'warning')
            return redirect(url_for('auth.mfa_verify'))

    # 2. Generate a fresh 6-digit OTP
    otp_code = generate_otp(length=6)
    session['mfa_otp_code'] = otp_code
    session['mfa_otp_expiry'] = (datetime.utcnow() + timedelta(seconds=300)).isoformat()
    session['mfa_otp_attempts'] = 0
    session['mfa_last_resend_time'] = datetime.utcnow().isoformat()

    # 3. Dispatch email and log OTP to server console
    from app import mail as flask_mail
    send_otp_email(pending_email, otp_code, mail=flask_mail)

    import sys as _sys
    _line = '=' * 60
    _otp_lines = [
        '',
        _line,
        '[PHISHGUARD MFA] Resent OTP dispatched to : {}'.format(pending_email),
        '[PHISHGUARD MFA] One-Time Passcode         : {}'.format(otp_code),
        '[PHISHGUARD MFA] Valid for                 : 5 minutes',
        _line,
        '',
    ]
    try:
        for _line_str in _otp_lines:
            _sys.__stderr__.write(_line_str + '\n')
        _sys.__stderr__.flush()
    except Exception:
        pass

    log_action_by_email(pending_email, 'MFA OTP Resent Dispatched', client_ip)
    flash('A fresh one-time passcode has been dispatched.', 'success')
    return redirect(url_for('auth.mfa_verify'))


# ======================================================================
# ROUTE 4: /auth/logout — Session Termination
# ======================================================================
@auth_bp.route('/logout')
def logout():
    """
    Logout endpoint.
    Clears the server-side session and writes a logout activity log entry.
    Redirects the user back to the login page.
    """
    # Retrieve the email before clearing session so we can log it
    user_email = session.get('email', 'unknown')
    client_ip = request.remote_addr

    # Write the logout event to the activity log
    log_action_by_email(user_email, 'User Logged Out', client_ip)

    # Destroy all server-side session data
    session.clear()

    flash('You have been logged out successfully.', 'info')
    response = make_response(redirect(url_for('auth.login')))
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'
    return response


# ======================================================================
# ROUTE 5: /auth/mfa_totp — Phase 2 TOTP (Google Authenticator) Verification
# ======================================================================
@auth_bp.route('/mfa_totp', methods=['GET', 'POST'])
def mfa_totp():
    """
    TOTP MFA Phase 2 endpoint.
    GET  — Renders the TOTP code entry page (no countdown timer, as TOTP
           codes refresh every 30 seconds in the Authenticator app).
    POST — Validates the submitted 6-digit code against the user's stored
           TOTP secret using the pyotp library.
    """
    # Guard: If no MFA session is active, redirect the user back to login
    if 'mfa_pending_email' not in session or session.get('mfa_method') != 'totp':
        flash('No active authentication session. Please log in first.', 'warning')
        return redirect(url_for('auth.login'))

    # Read MFA state from the session
    pending_email = session.get('mfa_pending_email')
    otp_attempts = session.get('mfa_otp_attempts', 0)
    remaining_attempts = 3 - otp_attempts
    client_ip = request.remote_addr

    if request.method == 'GET':
        return render_template('auth/mfa_totp.html',
                               remaining_attempts=remaining_attempts,
                               masked_email=pending_email)

    # --- POST: Process the submitted TOTP code ---
    submitted_code = request.form.get('otp_code', '').strip()

    # Step 1: Check whether the maximum attempt limit has already been reached
    if otp_attempts >= 3:
        log_action_by_email(pending_email, 'TOTP Failed - Maximum Attempts Exceeded', client_ip)
        session.clear()
        flash('Maximum MFA attempts exceeded. Please log in again.', 'danger')
        return redirect(url_for('auth.login'))

    # Step 2: Retrieve the user's TOTP secret from the database
    pending_user_id = session.get('mfa_pending_user_id')
    user_record = User.query.get(pending_user_id)

    if user_record is None or not user_record.totp_secret:
        session.clear()
        flash('Authentication error. Please log in again.', 'danger')
        return redirect(url_for('auth.login'))

    # Step 3: Verify the submitted code against the stored TOTP secret
    is_valid = verify_totp_code(user_record.totp_secret, submitted_code)

    if not is_valid:
        # Increment the failed attempt counter in the session
        session['mfa_otp_attempts'] = otp_attempts + 1
        new_remaining = 3 - session['mfa_otp_attempts']

        if new_remaining <= 0:
            log_action_by_email(pending_email, 'TOTP Failed - Maximum Attempts Exceeded', client_ip)
            session.clear()
            flash('Maximum MFA attempts exceeded. Please log in again.', 'danger')
            return redirect(url_for('auth.login'))

        log_action_by_email(pending_email, 'TOTP Failed - Wrong Code Entered', client_ip)
        flash('Incorrect code. You have {} attempt(s) remaining.'.format(new_remaining), 'danger')
        return render_template('auth/mfa_totp.html',
                               remaining_attempts=new_remaining,
                               masked_email=pending_email)

    # Step 4: TOTP code is valid — grant full access
    # Build the full authenticated session
    session.clear()
    session['user_id'] = user_record.id
    session['email'] = user_record.email
    session['username'] = user_record.username
    session['role'] = user_record.role
    session['login_time'] = datetime.utcnow().isoformat()
    session['is_authenticated'] = True
    session.permanent = True

    # Step 5: Handle the trusted device option
    trust_device_checked = request.form.get('trust_device', None)

    # Determine the redirect URL based on role
    if user_record.role == 'admin':
        target_url = url_for('admin.admin_dashboard')
    elif user_record.role == 'staff':
        target_url = url_for('admin.admin_dashboard')
    else:
        target_url = url_for('dashboard.customer_dashboard')

    response = make_response(redirect(target_url))

    if trust_device_checked is not None:
        new_device_token = secrets.token_hex(32)
        user_record.trusted_device_token = new_device_token
        try:
            db.session.commit()
        except Exception as db_err:
            db.session.rollback()
            print('[ERROR] Failed to save trusted device token: {}'.format(db_err))

        cookie_max_age = 30 * 24 * 60 * 60
        response.set_cookie(
            'trusted_device',
            value=new_device_token,
            max_age=cookie_max_age,
            httponly=True,
            secure=False,
            samesite='Lax'
        )

    log_action_by_email(user_record.email, 'TOTP Verified - Login Successful', client_ip)
    flash('Authentication successful. Welcome to PhishGuard.', 'success')
    return response


# ======================================================================
# ROUTE 5: /auth/forgot-password - Self-Service Password Reset Request
# ======================================================================
@auth_bp.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    """
    Password reset step 1: validate email and apply role-based reset rules.
    - Customer: generate 6-digit OTP and dispatch email.
    - Staff: block online reset and direct to Administrator.
    - Admin: block online reset and require server console reset.
    """
    if request.method == 'GET':
        return render_template('auth/forgot_password.html')

    input_email = request.form.get('email', '').strip().lower()
    client_ip = request.remote_addr

    # 1. Validate email format
    if not input_email or not is_valid_email(input_email):
        flash('Please enter a valid email address.', 'danger')
        return render_template('auth/forgot_password.html', email=input_email)

    # 2. Look up user in database
    user_record = User.query.filter_by(email=input_email).first()
    if user_record is None:
        flash('No account found with this email address.', 'danger')
        log_action_by_email(input_email, 'Password Reset Failed - Email Not Found', client_ip)
        return render_template('auth/forgot_password.html', email=input_email)

    # 3. Block administrator accounts
    if user_record.role == 'admin' or input_email == 'admin@phishguard.com':
        log_action_by_email(input_email, 'Password Reset Blocked - Admin Role', client_ip)
        flash('For security reasons, Administrator passwords must be reset directly on the server console.', 'danger')
        return render_template('auth/forgot_password.html', email=input_email, role_notice='admin')

    # 4. Block staff accounts
    if user_record.role == 'staff':
        log_action_by_email(input_email, 'Password Reset Blocked - Staff Role', client_ip)
        flash('Staff accounts cannot be reset online. Please contact your Administrator to reset your password.', 'warning')
        return render_template('auth/forgot_password.html', email=input_email, role_notice='staff')

    # 5. Check customer account activation status
    if not user_record.is_active:
        flash('Your account has been deactivated. Please contact support.', 'danger')
        log_action_by_email(input_email, 'Password Reset Blocked - Account Inactive', client_ip)
        return render_template('auth/forgot_password.html', email=input_email)

    # 6. Customer flow: generate 6-digit OTP
    otp_code = generate_otp(length=6)

    # Store reset session state (5-min expiry, max 3 attempts, 60s resend cooldown)
    session['reset_email'] = input_email
    session['reset_otp_code'] = otp_code
    session['reset_otp_expiry'] = (datetime.utcnow() + timedelta(minutes=5)).isoformat()
    session['reset_otp_attempts'] = 0
    session['reset_verified'] = False
    session['reset_last_resend_time'] = datetime.utcnow().isoformat()

    # 7. Dispatch OTP email and log to console
    from app import mail as flask_mail
    send_otp_email(input_email, otp_code, mail=flask_mail)

    # Print OTP to stderr for local development visibility
    import sys as _sys
    _line = '=' * 60
    _otp_lines = [
        '',
        _line,
        '[PHISHGUARD RESET] Password Reset OTP for : {}'.format(input_email),
        '[PHISHGUARD RESET] One-Time Passcode      : {}'.format(otp_code),
        '[PHISHGUARD RESET] Valid for              : 5 minutes',
        _line,
        '',
    ]
    try:
        for _line_str in _otp_lines:
            _sys.__stderr__.write(_line_str + '\n')
        _sys.__stderr__.flush()
    except Exception:
        pass

    log_action_by_email(input_email, 'Password Reset OTP Dispatched', client_ip)
    flash('A 6-digit verification code has been sent to your email.', 'success')
    return redirect(url_for('auth.reset_password_verify'))


# ======================================================================
# ROUTE 6: /auth/reset-password-verify - Verify Password Reset OTP
# ======================================================================
@auth_bp.route('/reset-password-verify', methods=['GET', 'POST'])
def reset_password_verify():
    """
    Password reset step 2: verify the 6-digit OTP and mark reset_verified=True.
    """
    reset_email = session.get('reset_email')
    stored_otp = session.get('reset_otp_code')

    # Prevent bypass without an active reset session
    if not reset_email or not stored_otp:
        flash('Please enter your email to start the password reset process.', 'warning')
        return redirect(url_for('auth.forgot_password'))

    if request.method == 'GET':
        remaining_attempts = 3 - session.get('reset_otp_attempts', 0)
        # Compute remaining 60-second resend cooldown
        last_resend = session.get('reset_last_resend_time')
        cooldown_seconds = 0
        if last_resend:
            diff = (datetime.utcnow() - datetime.fromisoformat(last_resend)).total_seconds()
            if diff < 60:
                cooldown_seconds = int(60 - diff)
        return render_template('auth/reset_verify.html', masked_email=reset_email, remaining_attempts=remaining_attempts, cooldown_seconds=cooldown_seconds)

    # POST request: verify submitted OTP
    submitted_otp = request.form.get('otp', '').strip()
    client_ip = request.remote_addr
    otp_attempts = session.get('reset_otp_attempts', 0)

    # 1. Check 5-minute OTP expiration
    expiry_str = session.get('reset_otp_expiry')
    if expiry_str and datetime.utcnow() > datetime.fromisoformat(expiry_str):
        session.pop('reset_otp_code', None)
        flash('The verification code has expired. Please request a new one.', 'danger')
        return redirect(url_for('auth.forgot_password'))

    # 2. Compare OTP code
    if submitted_otp != stored_otp:
        session['reset_otp_attempts'] = otp_attempts + 1
        new_remaining = 3 - session['reset_otp_attempts']

        if new_remaining <= 0:
            log_action_by_email(reset_email, 'Password Reset Failed - Exceeded Max Attempts', client_ip)
            session.clear()
            flash('Maximum verification attempts exceeded. Please start again.', 'danger')
            return redirect(url_for('auth.forgot_password'))

        log_action_by_email(reset_email, 'Password Reset OTP Failed - Wrong Code', client_ip)
        flash('Incorrect verification code. You have {} attempt(s) remaining.'.format(new_remaining), 'danger')
        return render_template('auth/reset_verify.html', masked_email=reset_email, remaining_attempts=new_remaining)

    # 3. OTP verified; grant password reset permission
    session['reset_verified'] = True
    log_action_by_email(reset_email, 'Password Reset OTP Verified Successfully', client_ip)
    flash('Code verified successfully. Please enter your new password.', 'success')
    return redirect(url_for('auth.reset_new_password'))


# ======================================================================
# ROUTE 7: /auth/reset-resend-otp - Resend Password Reset OTP (60s Cooldown)
# ======================================================================
@auth_bp.route('/reset-resend-otp', methods=['POST'])
def reset_resend_otp():
    """
    Allow resending the password reset OTP with a strict 60-second cooldown.
    """
    reset_email = session.get('reset_email')
    if not reset_email:
        flash('Session expired. Please start over.', 'warning')
        return redirect(url_for('auth.forgot_password'))

    # 1. Enforce 60-second resend cooldown
    last_resend = session.get('reset_last_resend_time')
    if last_resend:
        diff = (datetime.utcnow() - datetime.fromisoformat(last_resend)).total_seconds()
        if diff < 60:
            remaining_wait = int(60 - diff)
            flash('Please wait {} second(s) before requesting a new code.'.format(remaining_wait), 'warning')
            return redirect(url_for('auth.reset_password_verify'))

    # 2. Generate new OTP and record timestamp
    new_otp = generate_otp(length=6)
    session['reset_otp_code'] = new_otp
    session['reset_otp_expiry'] = (datetime.utcnow() + timedelta(minutes=5)).isoformat()
    session['reset_otp_attempts'] = 0
    session['reset_last_resend_time'] = datetime.utcnow().isoformat()

    from app import mail as flask_mail
    send_otp_email(reset_email, new_otp, mail=flask_mail)

    import sys as _sys
    try:
        _sys.__stderr__.write('\n[PHISHGUARD RESET] Resent OTP for {}: {}\n\n'.format(reset_email, new_otp))
        _sys.__stderr__.flush()
    except Exception:
        pass

    log_action_by_email(reset_email, 'Password Reset OTP Resent Dispatched', request.remote_addr)
    flash('A fresh verification code has been dispatched.', 'success')
    return redirect(url_for('auth.reset_password_verify'))


# ======================================================================
# ROUTE 8: /auth/reset-new-password - Set New Password (Bcrypt)
# ======================================================================
@auth_bp.route('/reset-new-password', methods=['GET', 'POST'])
def reset_new_password():
    """
    Password reset step 3: validate password policy and update Bcrypt hash.
    """
    reset_email = session.get('reset_email')
    is_verified = session.get('reset_verified', False)

    # Require verified OTP before allowing password change
    if not reset_email or not is_verified:
        flash('Please verify your email before setting a new password.', 'warning')
        return redirect(url_for('auth.forgot_password'))

    if request.method == 'GET':
        return render_template('auth/reset_password.html')

    # POST request: validate and update password
    new_password = request.form.get('password', '')
    confirm_password = request.form.get('confirm_password', '')
    client_ip = request.remote_addr

    # 1. Confirm password match
    if new_password != confirm_password:
        flash('Passwords do not match. Please try again.', 'danger')
        return render_template('auth/reset_password.html')

    # 2. Validate password strength (>= 8 chars, uppercase, digit)
    is_strong, err_msg = is_strong_password(new_password)
    if not is_strong:
        flash(err_msg, 'danger')
        return render_template('auth/reset_password.html')

    # 3. Look up user record
    user_record = User.query.filter_by(email=reset_email).first()
    if user_record is None:
        session.clear()
        flash('User account not found. Please register or contact support.', 'danger')
        return redirect(url_for('auth.login'))

    # 4. Prevent reusing the current password
    if bcrypt.check_password_hash(user_record.password_hash, new_password.encode('utf-8')):
        flash('New password cannot be the same as your current password. Please choose a different password.', 'warning')
        return render_template('auth/reset_password.html')

    # 5. Hash new password with Bcrypt and save
    password_bytes = new_password.encode('utf-8')
    new_password_hash = bcrypt.generate_password_hash(password_bytes).decode('utf-8')

    user_record.password_hash = new_password_hash
    # Revoke trusted device tokens after password reset
    user_record.trusted_device_token = None

    try:
        db.session.commit()
    except Exception as db_err:
        db.session.rollback()
        flash('Database error occurred while resetting password. Please try again.', 'danger')
        print('[ERROR] Password reset DB commit failed: {}'.format(db_err))
        return render_template('auth/reset_password.html')

    # 6. Write audit log and clear temporary reset session keys
    log_action_by_email(reset_email, 'Password Reset Completed Successfully', client_ip)

    session.pop('reset_email', None)
    session.pop('reset_otp_code', None)
    session.pop('reset_otp_expiry', None)
    session.pop('reset_otp_attempts', None)
    session.pop('reset_verified', None)

    flash('Your password has been successfully reset! Please sign in with your new password.', 'success')
    return redirect(url_for('auth.login'))


# =====================================================================
# ROUTE 9: /auth/profile - User Self-Service Profile & Security Center
# =====================================================================
@auth_bp.route('/profile', methods=['GET', 'POST'])
def profile():
    """
    User Self-Service Profile & Security Management:
    - View account details (email, role, registration date, MFA status)
    - Update display username (with uniqueness check)
    - Change password (requires current password and strength policy)
    - Manage personal Browser Extension API key
    """
    if not session.get('is_authenticated'):
        flash('Please sign in to access your account profile.', 'warning')
        return redirect(url_for('auth.login'))

    user_id = session.get('user_id')
    user = User.query.get(user_id)
    if not user:
        session.clear()
        flash('User account not found. Please sign in again.', 'danger')
        return redirect(url_for('auth.login'))

    client_ip = request.remote_addr or '127.0.0.1'

    if request.method == 'POST':
        action_type = request.form.get('action_type', 'update_info')

        # ---- Action 1: Update Username ----
        if action_type == 'update_info':
            new_username = request.form.get('username', '').strip()
            if not new_username:
                flash('Username cannot be blank.', 'danger')
                return redirect(url_for('auth.profile'))

            if len(new_username) < 2 or len(new_username) > 30:
                flash('Username must be between 2 and 30 characters.', 'danger')
                return redirect(url_for('auth.profile'))

            if new_username != user.username:
                # Check for duplicate username
                existing_user = User.query.filter(User.username.ilike(new_username), User.id != user.id).first()
                if existing_user:
                    flash('This username is already taken. Please choose another one.', 'danger')
                    return redirect(url_for('auth.profile'))

                old_username = user.username
                user.username = new_username
                try:
                    db.session.commit()
                    session['username'] = new_username
                    log_action_by_email(user.email, f'Updated Username: "{old_username}" -> "{new_username}"', client_ip)
                    flash('Profile username updated successfully!', 'success')
                except Exception as db_err:
                    db.session.rollback()
                    flash('Failed to update username due to a database error.', 'danger')
                    print(f'[ERROR] Username update commit failed: {db_err}')
            else:
                flash('No changes were made to your username.', 'info')

            return redirect(url_for('auth.profile'))

        # ---- Action 2: Change Password ----
        elif action_type == 'change_password':
            current_password = request.form.get('current_password', '')
            new_password = request.form.get('new_password', '')
            confirm_password = request.form.get('confirm_password', '')

            # 1. Verify current password
            if not current_password or not bcrypt.check_password_hash(user.password_hash, current_password.encode('utf-8')):
                flash('Current password is incorrect. Please try again.', 'danger')
                return redirect(url_for('auth.profile'))

            # 2. Verify new password confirmation
            if new_password != confirm_password:
                flash('New passwords do not match. Please try again.', 'danger')
                return redirect(url_for('auth.profile'))

            # 3. Validate password strength policy
            is_strong, err_msg = is_strong_password(new_password)
            if not is_strong:
                flash(err_msg, 'danger')
                return redirect(url_for('auth.profile'))

            # 4. Prevent reusing the current password
            if bcrypt.check_password_hash(user.password_hash, new_password.encode('utf-8')):
                flash('New password cannot be the same as your current password. Please choose a different password.', 'warning')
                return redirect(url_for('auth.profile'))

            # 5. Hash new password with Bcrypt and update
            password_bytes = new_password.encode('utf-8')
            new_password_hash = bcrypt.generate_password_hash(password_bytes).decode('utf-8')

            user.password_hash = new_password_hash
            user.trusted_device_token = None  # Reset trusted devices after password change

            try:
                db.session.commit()
                log_action_by_email(user.email, 'User Changed Account Password Successfully', client_ip)
                flash('Your password has been changed successfully!', 'success')
            except Exception as db_err:
                db.session.rollback()
                flash('Database error occurred while changing password. Please try again.', 'danger')
                print(f'[ERROR] Password change commit failed: {db_err}')

            return redirect(url_for('auth.profile'))

        # ---- Action 3: Generate / Regenerate Browser Extension Personal API Key ----
        elif action_type == 'generate_api_token':
            new_token = 'pg_live_' + secrets.token_urlsafe(32)
            had_existing = bool(user.api_token)
            user.api_token = new_token
            try:
                db.session.commit()
                action_label = (
                    'Regenerated Browser Extension API Token'
                    if had_existing else
                    'Generated Browser Extension API Token'
                )
                log_action_by_email(user.email, action_label, client_ip)
                flash(
                    'New Browser Extension API Token generated! Copy it into the PhishGuard Edge/Chrome Extension settings.',
                    'success',
                )
            except Exception as db_err:
                db.session.rollback()
                flash('Failed to generate API token due to a database error.', 'danger')
                print(f'[ERROR] API token generation commit failed: {db_err}')

            return redirect(url_for('auth.profile') + '#extension-api')

        # ---- Action 4: Revoke Browser Extension Personal API Key ----
        elif action_type == 'revoke_api_token':
            if user.api_token:
                user.api_token = None
                try:
                    db.session.commit()
                    log_action_by_email(user.email, 'Revoked Browser Extension API Token', client_ip)
                    flash('Browser Extension API Token revoked. Existing extension sessions using it will no longer authenticate.', 'warning')
                except Exception as db_err:
                    db.session.rollback()
                    flash('Failed to revoke API token due to a database error.', 'danger')
                    print(f'[ERROR] API token revocation commit failed: {db_err}')
            else:
                flash('No active API token to revoke.', 'info')

            return redirect(url_for('auth.profile') + '#extension-api')

    return render_template('auth/profile.html', user=user)


