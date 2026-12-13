import re

from flask import Blueprint, render_template, redirect, url_for, session, flash, request, jsonify
from models.models import db, User, ActivityLog, DetectionHistory, QuizResult
from utils.activity_logger import get_all_logs_for_admin, log_action_by_email
from blueprints.awareness import get_awareness_tier


# Create the admin blueprint object
admin_bp = Blueprint('admin', __name__, url_prefix='/admin')


# ------------------------------------------------------------------
# Helper: Check that the current session belongs to an 'admin' user ONLY.
# Used to guard routes that require full super-admin privileges,
# specifically the /admin/create_user endpoint.
# ------------------------------------------------------------------
def require_admin_role():
    """
    Verify that the session is active and the user role is strictly 'admin'.
    Staff users are intentionally excluded — this guard is for admin-only routes.
    Returns True if access is permitted, False otherwise.
    """
    # Check that the user is authenticated at all
    if not session.get('is_authenticated'):
        return False

    # Only the 'admin' role passes this strict check
    if session.get('role') != 'admin':
        return False

    return True


# ------------------------------------------------------------------
# Helper: Check that the current session belongs to 'admin' OR 'staff'.
# Used to guard the admin dashboard, which both roles can access.
# Staff users have read access to KPI data and activity logs,
# but cannot create accounts (that is enforced by require_admin_role).
# ------------------------------------------------------------------
def require_admin_or_staff_role():
    """
    Verify that the session is active and the user role is either 'admin' or 'staff'.
    Returns True if access is permitted, False otherwise.
    """
    # Check that the user is authenticated at all
    if not session.get('is_authenticated'):
        return False

    # Both 'admin' and 'staff' roles are permitted to view the admin dashboard
    current_role = session.get('role')
    if current_role == 'admin' or current_role == 'staff':
        return True

    # Any other role (e.g., 'customer') is denied
    return False


# ------------------------------------------------------------------
# Helper: Validate email format using the same regex as auth.py.
# Keeps validation logic consistent across the codebase.
# ------------------------------------------------------------------
def is_valid_email_format(email_string):
    """
    Check whether the provided string is a structurally valid email address.
    Returns True if valid, False otherwise.
    """
    email_pattern = re.compile(r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$')
    if email_pattern.match(email_string):
        return True
    return False


# ------------------------------------------------------------------
# Helper: Validate password strength using the same rules as auth.py.
# Keeps password policy enforcement consistent across the codebase.
# ------------------------------------------------------------------
def is_strong_password(password_string):
    """
    Enforce the minimum password strength policy:
      - At least 8 characters long
      - At least one uppercase letter
      - At least one numeric digit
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
# ROUTE 1: /admin/ — Admin and Staff Surveillance Dashboard
# ======================================================================
@admin_bp.route('/')
def admin_dashboard():
    """
    Admin and Staff dashboard endpoint.
    Both 'admin' and 'staff' roles are permitted access.
    Fetches live KPI metrics and the complete activity log from the database
    and passes them to the admin dashboard template for rendering.

    The template uses the 'user_role' context variable to conditionally show
    or hide sections that are exclusive to administrators (e.g., the
    Internal Account Provisioning Station form).
    """
    # Step 1: Enforce access — only 'admin' and 'staff' roles may enter
    if not require_admin_or_staff_role():
        flash('Access denied. Administrator or Staff privileges are required.', 'danger')
        return redirect(url_for('auth.login'))

    # Step 2: Fetch aggregate KPI metrics from the database

    # Count total registered users across all roles
    total_users = User.query.count()

    # Count total email scans recorded in the detection history table
    total_scans = DetectionHistory.query.count()

    # Count only the high-risk detections for the threat summary KPI
    high_risk_count = DetectionHistory.query.filter_by(risk_level='HIGH RISK').count()

    # Step 3: Retrieve all activity log entries for the live log table (most recent first)
    all_activity_logs = get_all_logs_for_admin(limit=200)

    # Step 3.1: Retrieve all users (staff and customer) for the User Directory
    all_users = User.query.order_by(User.created_at.desc()).all()

    # Step 3.2: Security Awareness & Training Surveillance metrics
    total_quizzes = QuizResult.query.count()
    if total_quizzes > 0:
        avg_score_raw = db.session.query(db.func.avg(QuizResult.score)).scalar() or 0.0
        avg_score = round(float(avg_score_raw), 1)
        avg_percentage = round((avg_score / 10.0) * 100, 1)
    else:
        avg_score = 0.0
        avg_percentage = 0.0

    unique_trainees = db.session.query(QuizResult.user_id).distinct().count()
    total_customers = User.query.filter_by(role='customer').count()
    training_coverage = round((unique_trainees / total_customers * 100), 1) if total_customers > 0 else 0.0

    recent_quiz_records = QuizResult.query.order_by(QuizResult.completed_at.desc()).all()
    recent_quiz_data = []
    for q in recent_quiz_records:
        u_rec = User.query.get(q.user_id)
        t_info = get_awareness_tier(q.score, q.total_questions)
        recent_quiz_data.append({
            'id': q.id,
            'username': u_rec.username if u_rec else 'Unknown User',
            'email': u_rec.email if u_rec else 'N/A',
            'score': q.score,
            'total_questions': q.total_questions,
            'tier': t_info['tier'],
            'grade': t_info['grade'],
            'badge_color': t_info['badge_color'],
            'completed_at': q.completed_at
        })

    # Step 4: Compile all template context variables into a single dictionary.
    # 'user_role' is passed so the template can conditionally render admin-only
    # sections like the Internal Account Provisioning Station.
    dashboard_context = {
        'total_users':          total_users,
        'total_scans':          total_scans,
        'high_risk_count':      high_risk_count,
        'system_accuracy':      '99.37',                      # Published model benchmark accuracy
        'activity_logs':        all_activity_logs,
        'users_list':           all_users,                    # Passed to template for User Directory table
        'admin_email':          session.get('email', 'Staff'),
        'admin_username':       session.get('username', 'Staff'),  # Title-cased name for welcome greeting
        'user_role':            session.get('role', 'staff'),      # Passed to template for role-based UI rendering
        # Security Awareness Surveillance
        'total_quizzes':        total_quizzes,
        'avg_quiz_score':       avg_score,
        'avg_quiz_percentage':  avg_percentage,
        'unique_trainees':      unique_trainees,
        'training_coverage':    training_coverage,
        'recent_quizzes':       recent_quiz_data,
    }

    return render_template('dashboard/admin_dashboard.html', **dashboard_context)


# ======================================================================
# ROUTE 2: /admin/create_user — Internal Account Provisioning (POST only)
# ======================================================================
@admin_bp.route('/create_user', methods=['POST'])
def create_user():
    """
    Internal account provisioning endpoint. ADMIN ONLY.
    This route is exclusively reserved for 'admin' role users.
    'staff' users do not have the privilege to create new accounts.

    Accepts a JSON POST body with:
        full_name   (str) - The display name for the new internal account
        email       (str) - The corporate email address for the new account
        password    (str) - The plaintext password (will be bcrypt-hashed here)
        chosen_role (str) - Must be exactly 'staff' or 'admin'

    Returns a JSON response:
        {'success': True,  'message': '...'}  on success
        {'success': False, 'message': '...'}  on any validation or DB failure
    """
    # -----------------------------------------------------------------------
    # Step 1: Strictly verify that the logged-in user holds the 'admin' role.
    # Staff users are explicitly denied — they can view but not create accounts.
    # -----------------------------------------------------------------------
    if not require_admin_role():
        # Return a JSON 403 response so the frontend AJAX handler can display
        # a proper error toast instead of a full-page redirect
        return jsonify({
            'success': False,
            'message': 'Access denied. Only administrators can create internal accounts.'
        }), 403

    # -----------------------------------------------------------------------
    # Step 2: Parse the incoming JSON request body.
    # The frontend form sends data as JSON via the fetch() AJAX call.
    # -----------------------------------------------------------------------
    request_data = request.get_json()

    # Guard against malformed or missing JSON body
    if request_data is None:
        return jsonify({
            'success': False,
            'message': 'Invalid request format. Expected JSON body.'
        }), 400

    # Extract each required field from the parsed JSON, stripping extra whitespace.
    # NOTE: 'chosen_role' is intentionally NOT extracted from the request.
    # This endpoint exclusively creates 'staff' accounts — the role is hardcoded
    # in Step 9 below. Administrators cannot self-escalate or provision other admins
    # through this endpoint.
    input_full_name  = request_data.get('full_name', '').strip()
    input_email      = request_data.get('email',     '').strip().lower()
    input_password   = request_data.get('password',  '')

    # -----------------------------------------------------------------------
    # Step 3: Validate the full name field.
    # Rules: required, minimum 3 characters, maximum 30 characters,
    #        letters and spaces only (no numbers or special characters).
    # -----------------------------------------------------------------------
    if not input_full_name:
        return jsonify({'success': False, 'message': 'Full name is required.'}), 400

    if len(input_full_name) < 3:
        return jsonify({'success': False, 'message': 'Full name must be at least 3 characters long.'}), 400

    if len(input_full_name) > 30:
        return jsonify({'success': False, 'message': 'Full name must not exceed 30 characters.'}), 400

    name_pattern = re.compile(r'^[A-Za-z\s]+$')
    if not name_pattern.match(input_full_name):
        return jsonify({'success': False, 'message': 'Full name must contain letters and spaces only.'}), 400

    # Normalize the display name to Title Case (e.g., "john doe" -> "John Doe")
    normalized_name = input_full_name.title()

    # -----------------------------------------------------------------------
    # Step 4: Validate the email address field.
    # -----------------------------------------------------------------------
    if not input_email:
        return jsonify({'success': False, 'message': 'Corporate email address is required.'}), 400

    if not is_valid_email_format(input_email):
        return jsonify({'success': False, 'message': 'Please enter a valid email address format.'}), 400

    # -----------------------------------------------------------------------
    # Step 5: Validate password strength using the shared helper function.
    # NOTE: Role validation is intentionally absent. The role is hardcoded
    # to 'staff' in Step 9 — no role selection is permitted via this endpoint.
    # -----------------------------------------------------------------------
    if not input_password:
        return jsonify({'success': False, 'message': 'Password is required.'}), 400

    password_ok, password_error = is_strong_password(input_password)
    if not password_ok:
        return jsonify({'success': False, 'message': password_error}), 400

    # -----------------------------------------------------------------------
    # Step 7: Check for duplicate email and username in the database.
    # Both the email and username columns have UNIQUE constraints.
    # -----------------------------------------------------------------------
    existing_by_email = User.query.filter_by(email=input_email).first()
    if existing_by_email is not None:
        return jsonify({
            'success': False,
            'message': 'An account with this email address already exists.'
        }), 409

    existing_by_name = User.query.filter_by(username=normalized_name).first()
    if existing_by_name is not None:
        return jsonify({
            'success': False,
            'message': 'An account with the name "{}" already exists.'.format(normalized_name)
        }), 409

    # -----------------------------------------------------------------------
    # Step 8: Hash the plaintext password securely via bcrypt.
    # bcrypt generates and embeds a unique random salt per call automatically.
    # -----------------------------------------------------------------------
    from app import bcrypt
    raw_password_bytes = input_password.encode('utf-8')
    hashed_password = bcrypt.generate_password_hash(raw_password_bytes).decode('utf-8')

    # -----------------------------------------------------------------------
    # Step 9: Build the new User record and commit it to the database.
    # -----------------------------------------------------------------------
    from datetime import datetime

    new_internal_user = User()
    new_internal_user.username      = normalized_name   # Title-cased validated display name
    new_internal_user.email         = input_email        # Lowercase validated corporate email
    new_internal_user.password_hash = hashed_password   # bcrypt hash — never store plaintext
    new_internal_user.role          = 'staff'            # HARDCODED: this endpoint only creates staff accounts
    new_internal_user.is_active     = True               # Account is immediately active
    new_internal_user.is_mfa_verified = False            # MFA will be required on first login
    new_internal_user.created_at    = datetime.utcnow()  # Record the creation timestamp

    try:
        db.session.add(new_internal_user)
        db.session.commit()
    except Exception as database_error:
        db.session.rollback()
        print('[ERROR] Admin create_user DB commit failed: {}'.format(database_error))
        return jsonify({
            'success': False,
            'message': 'A database error occurred. Please try again.'
        }), 500

    # -----------------------------------------------------------------------
    # Step 10: Write the provisioning event to the activity log.
    # The log message is explicit enough for audit trail purposes.
    # The 'Admin Created New Internal User' message matches the spec exactly.
    # -----------------------------------------------------------------------
    admin_email_address = session.get('email', 'unknown')
    client_ip_address   = request.remote_addr

    log_action_by_email(
        admin_email_address,
        'Admin Created New Internal User — {} ({}) as Staff'.format(
            normalized_name, input_email
        ),
        client_ip_address
    )

    # -----------------------------------------------------------------------
    # Step 11: Return a success JSON response with a clear confirmation message.
    # The frontend JavaScript reads this and displays a success toast notification.
    # -----------------------------------------------------------------------
    return jsonify({
        'success': True,
        'message': 'Staff account created successfully for {} ({}).'.format(
            normalized_name, input_email
        )
    }), 201


# ======================================================================
# ROUTE 3: /admin/toggle_user_status — Toggle User Active Status (POST)
# ======================================================================
@admin_bp.route('/toggle_user_status', methods=['POST'])
def toggle_user_status():
    """
    Toggle user active/inactive status (Admin Only).
    Allows Admin to deactivate suspicious or former staff/users.
    """
    if not require_admin_role():
        return jsonify({'success': False, 'message': 'Access denied. Administrator privileges required.'}), 403

    data = request.get_json() or {}
    user_id = data.get('user_id')
    user = User.query.get(user_id)

    if not user:
        return jsonify({'success': False, 'message': 'User not found.'}), 404

    # Prevent admin from deactivating themselves
    if user.email == session.get('email'):
        return jsonify({'success': False, 'message': 'You cannot deactivate your own administrative account.'}), 400

    user.is_active = not user.is_active
    db.session.commit()

    status_str = 'Activated' if user.is_active else 'Deactivated'
    log_action_by_email(
        session.get('email', 'admin'),
        f'Admin {status_str} User: {user.username} ({user.email})',
        request.remote_addr
    )

    return jsonify({
        'success': True,
        'message': f'User {user.username} has been {status_str.lower()}.',
        'is_active': user.is_active
    })


# ======================================================================
# ROUTE 4: /admin/edit_user — Update User Info (POST)
# ======================================================================
@admin_bp.route('/edit_user', methods=['POST'])
def edit_user():
    """
    Update username or reset password for any user/staff (Admin Only).
    """
    if not require_admin_role():
        return jsonify({'success': False, 'message': 'Access denied. Administrator privileges required.'}), 403

    from app import bcrypt
    data = request.get_json() or {}
    user_id = data.get('user_id')
    new_username = data.get('username', '').strip()
    new_password = data.get('new_password', '').strip()

    user = User.query.get(user_id)
    if not user:
        return jsonify({'success': False, 'message': 'User not found.'}), 404

    # Update username if provided
    if new_username and len(new_username) >= 3:
        user.username = new_username.title()

    # Update password if provided
    if new_password:
        if len(new_password) < 8:
            return jsonify({'success': False, 'message': 'Password must be at least 8 characters.'}), 400
        user.password_hash = bcrypt.generate_password_hash(new_password).decode('utf-8')

    db.session.commit()
    log_action_by_email(
        session.get('email', 'admin'),
        f'Admin Updated User Profile: {user.username} ({user.email})',
        request.remote_addr
    )

    return jsonify({
        'success': True,
        'message': f'Profile updated successfully for {user.username}.',
        'username': user.username
    })

