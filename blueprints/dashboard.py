from datetime import datetime, timedelta
from flask import Blueprint, render_template, redirect, url_for, session, flash, jsonify
from models.models import DetectionHistory, QuizResult
from blueprints.awareness import get_awareness_tier

# =====================================================================
# Customer Dashboard Blueprint — Statistical Dashboard & Charts
# Routes prefix: /dashboard
# =====================================================================

# Create the dashboard blueprint object
dashboard_bp = Blueprint('dashboard', __name__, url_prefix='/dashboard')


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
# ROUTE 1: /dashboard/ — Customer Control Hub with Statistical Charts
# ======================================================================
@dashboard_bp.route('/')
def customer_dashboard():
    """
    Customer dashboard endpoint.
    Requires an active authenticated session.
    Retrieves personal scan history and computes statistical analytics:
      1. Risk Level Proportions (Pie Chart: Low / Medium / High)
      2. Daily Scan Activity Timeline (Line Chart: Past 7 days)
    """
    # Step 1: Enforce authentication — redirect guests to login
    if not require_authenticated_session():
        flash('Please log in to access your dashboard.', 'warning')
        return redirect(url_for('auth.login'))

    # Step 2: Retrieve the authenticated user's ID from the session
    current_user_id = session.get('user_id')

    # Clean up any legacy stacked 'Quiz completed!' messages from session flashes
    if '_flashes' in session:
        session['_flashes'] = [f for f in session['_flashes'] if not f[1].startswith('Quiz completed!')]
        if not session['_flashes']:
            session.pop('_flashes', None)

    # Step 3: Fetch personal scan records belonging to this user
    try:
        personal_scan_records = DetectionHistory.query.filter_by(
            user_id=current_user_id
        ).order_by(
            DetectionHistory.scanned_at.desc()
        ).all()
    except Exception as query_error:
        personal_scan_records = []
        print('[WARNING] Could not retrieve scan records: {}'.format(query_error))

    # Step 4: Compute Statistical Analytics (Charts & Metrics)
    # 4.1 Risk level counts for Pie/Doughnut Chart
    low_risk_count = 0
    medium_risk_count = 0
    high_risk_count = 0

    for rec in personal_scan_records:
        level = (rec.risk_level or '').upper()
        if 'HIGH' in level:
            high_risk_count += 1
        elif 'MEDIUM' in level:
            medium_risk_count += 1
        else:
            low_risk_count += 1

    # 4.2 Daily scan trends for the past 7 days (Line Chart)
    today = datetime.utcnow().date()
    date_labels = []
    daily_counts = []

    for i in range(6, -1, -1):
        target_day = today - timedelta(days=i)
        date_str = target_day.strftime('%b %d')  # e.g., 'Nov 08'
        date_labels.append(date_str)
        # Count records matching this calendar day
        count_for_day = sum(
            1 for rec in personal_scan_records
            if rec.scanned_at and rec.scanned_at.date() == target_day
        )
        daily_counts.append(count_for_day)

    # Step 4.3: Fetch user's latest and best quiz result for awareness card
    latest_quiz = None
    latest_quiz_tier = None
    best_quiz_score = None
    try:
        latest_quiz = QuizResult.query.filter_by(
            user_id=current_user_id
        ).order_by(
            QuizResult.completed_at.desc()
        ).first()

        if latest_quiz:
            latest_quiz_tier = get_awareness_tier(latest_quiz.score, latest_quiz.total_questions)
            all_user_quizzes = QuizResult.query.filter_by(user_id=current_user_id).all()
            if all_user_quizzes:
                best_quiz_score = max(q.score for q in all_user_quizzes)
    except Exception as quiz_err:
        print('[WARNING] Could not retrieve quiz records: {}'.format(quiz_err))

    # Step 5: Build the template context
    dashboard_context = {
        'user_email': session.get('email', 'Unknown'),
        'username': session.get('username', 'User'),
        'user_role': session.get('role', 'customer'),
        'login_time': session.get('login_time', 'N/A'),
        'scan_records': personal_scan_records[:20],  # Show recent 20 in the ledger
        'total_scans_count': len(personal_scan_records),
        # Chart Data
        'chart_low': low_risk_count,
        'chart_medium': medium_risk_count,
        'chart_high': high_risk_count,
        'chart_dates': date_labels,
        'chart_daily_counts': daily_counts,
        # Awareness Card Data
        'latest_quiz': latest_quiz,
        'latest_quiz_tier': latest_quiz_tier,
        'best_quiz_score': best_quiz_score,
    }

    return render_template('dashboard/customer_dashboard.html', **dashboard_context)
