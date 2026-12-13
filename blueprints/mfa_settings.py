from flask import Blueprint, render_template, redirect, url_for, session, flash, request

from models.models import db, User
from utils.totp_helper import generate_totp_secret, get_totp_provisioning_uri, generate_qr_code_base64, verify_totp_code
from utils.activity_logger import log_action_by_email

# =====================================================================
# Multi-Factor Authentication (MFA) Settings Blueprint
# Handles: MFA method configuration, TOTP (Google Authenticator) setup,
#          QR code generation, and MFA method switching.
# Routes prefix: /settings
# =====================================================================

# Create the MFA settings blueprint object
mfa_settings_bp = Blueprint('mfa_settings', __name__, url_prefix='/settings')


# ------------------------------------------------------------------
# Helper: Check that the current session is authenticated
# ------------------------------------------------------------------
def require_authenticated_session():
    """
    Verify that the current session belongs to an authenticated user.
    Returns True if the session is valid, False otherwise.
    """
    if not session.get('is_authenticated'):
        return False
    return True


# ======================================================================
# ROUTE 1: /settings/mfa — View Current MFA Settings
# ======================================================================
@mfa_settings_bp.route('/mfa')
def mfa_settings():
    """
    MFA settings page.
    Displays the user's current MFA method and provides options to
    switch between Email OTP and Google Authenticator (TOTP).
    """
    # Enforce authentication
    if not require_authenticated_session():
        flash('Please log in to access settings.', 'warning')
        return redirect(url_for('auth.login'))

    # Retrieve the current user from the database
    current_user_id = session.get('user_id')
    user_record = User.query.get(current_user_id)

    if user_record is None:
        session.clear()
        flash('User not found. Please log in again.', 'danger')
        return redirect(url_for('auth.login'))

    return render_template('settings/mfa_settings.html',
                           current_method=user_record.mfa_method,
                           username=session.get('username', 'User'),
                           user_role=session.get('role', 'customer'))


# ======================================================================
# ROUTE 2: /settings/mfa/enable-totp — Start TOTP Setup (Show QR Code)
# ======================================================================
@mfa_settings_bp.route('/mfa/enable-totp', methods=['GET', 'POST'])
def enable_totp():
    """
    TOTP setup page.
    GET  — Generates a new TOTP secret, creates a QR code, and displays it
           for the user to scan with Google Authenticator.
    POST — Verifies the user's test code to confirm successful binding.
    """
    # Enforce authentication
    if not require_authenticated_session():
        flash('Please log in to access settings.', 'warning')
        return redirect(url_for('auth.login'))

    current_user_id = session.get('user_id')
    user_record = User.query.get(current_user_id)

    if user_record is None:
        session.clear()
        flash('User not found. Please log in again.', 'danger')
        return redirect(url_for('auth.login'))

    client_ip = request.remote_addr

    if request.method == 'GET':
        # Step 1: Generate a new TOTP secret
        new_secret = generate_totp_secret()

        # Step 2: Store the pending secret in the session (not yet saved to DB)
        # It will only be committed to the database after the user confirms with a valid code
        session['totp_setup_secret'] = new_secret

        # Step 3: Generate the provisioning URI and QR code
        provisioning_uri = get_totp_provisioning_uri(new_secret, user_record.email)
        qr_code_base64 = generate_qr_code_base64(provisioning_uri)

        return render_template('settings/totp_setup.html',
                               qr_code_base64=qr_code_base64,
                               totp_secret=new_secret,
                               username=session.get('username', 'User'),
                               user_role=session.get('role', 'customer'))

    # --- POST: Verify the test code ---
    submitted_code = request.form.get('totp_code', '').strip()
    pending_secret = session.get('totp_setup_secret')

    # Guard: If no pending secret in session, restart the setup
    if not pending_secret:
        flash('Setup session expired. Please try again.', 'warning')
        return redirect(url_for('mfa_settings.enable_totp'))

    # Verify the submitted code against the pending secret
    if not submitted_code or len(submitted_code) != 6:
        flash('Please enter a valid 6-digit code from your Authenticator app.', 'danger')
        # Re-render the setup page with the same QR code
        provisioning_uri = get_totp_provisioning_uri(pending_secret, user_record.email)
        qr_code_base64 = generate_qr_code_base64(provisioning_uri)
        return render_template('settings/totp_setup.html',
                               qr_code_base64=qr_code_base64,
                               totp_secret=pending_secret,
                               username=session.get('username', 'User'),
                               user_role=session.get('role', 'customer'))

    is_valid = verify_totp_code(pending_secret, submitted_code)

    if not is_valid:
        flash('Invalid code. Please check your Authenticator app and try again.', 'danger')
        provisioning_uri = get_totp_provisioning_uri(pending_secret, user_record.email)
        qr_code_base64 = generate_qr_code_base64(provisioning_uri)
        return render_template('settings/totp_setup.html',
                               qr_code_base64=qr_code_base64,
                               totp_secret=pending_secret,
                               username=session.get('username', 'User'),
                               user_role=session.get('role', 'customer'))

    # Code is valid — save the secret to the database and switch MFA method
    user_record.totp_secret = pending_secret
    user_record.mfa_method = 'totp'

    try:
        db.session.commit()
    except Exception as db_err:
        db.session.rollback()
        flash('Database error. Please try again.', 'danger')
        print('[ERROR] Failed to save TOTP secret: {}'.format(db_err))
        return redirect(url_for('mfa_settings.mfa_settings'))

    # Clean up the session
    session.pop('totp_setup_secret', None)

    log_action_by_email(user_record.email, 'TOTP Enabled - Google Authenticator Bound', client_ip)
    flash('Google Authenticator has been enabled successfully!', 'success')
    return redirect(url_for('mfa_settings.mfa_settings'))


# ======================================================================
# ROUTE 3: /settings/mfa/switch-otp — Switch Back to Email OTP
# ======================================================================
@mfa_settings_bp.route('/mfa/switch-otp', methods=['POST'])
def switch_to_otp():
    """
    Switch the user's MFA method back to Email OTP.
    Clears the stored TOTP secret from the database.
    """
    # Enforce authentication
    if not require_authenticated_session():
        flash('Please log in to access settings.', 'warning')
        return redirect(url_for('auth.login'))

    current_user_id = session.get('user_id')
    user_record = User.query.get(current_user_id)

    if user_record is None:
        session.clear()
        flash('User not found. Please log in again.', 'danger')
        return redirect(url_for('auth.login'))

    client_ip = request.remote_addr

    # Update the MFA method and clear the TOTP secret
    user_record.mfa_method = 'otp'
    user_record.totp_secret = None

    try:
        db.session.commit()
    except Exception as db_err:
        db.session.rollback()
        flash('Database error. Please try again.', 'danger')
        print('[ERROR] Failed to switch MFA method: {}'.format(db_err))
        return redirect(url_for('mfa_settings.mfa_settings'))

    log_action_by_email(user_record.email, 'MFA Switched to Email OTP', client_ip)
    flash('MFA method switched back to Email OTP successfully.', 'success')
    return redirect(url_for('mfa_settings.mfa_settings'))
