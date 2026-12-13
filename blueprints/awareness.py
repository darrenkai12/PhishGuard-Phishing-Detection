import os
import json
from datetime import datetime
from flask import Blueprint, render_template, request, redirect, url_for, session, flash, jsonify
from models.models import db, QuizResult, User
from utils.activity_logger import log_action_by_email

# =====================================================================
# Phishing Awareness & Training Blueprint
# Route Prefix: /awareness
# =====================================================================

awareness_bp = Blueprint('awareness', __name__, url_prefix='/awareness')

# =====================================================================
# 10 Simulated Phishing Email Scenarios & Multiple-Choice Questions
# Covers credential harvesting, spoofed domains, BEC, macros, delivery scams, and legitimate mail
# =====================================================================
QUIZ_QUESTIONS = [
    {
        "id": 1,
        "category": "Credential Harvesting",
        "sender": "PayPal Security Alerts <service@paypal-security-update.com>",
        "subject": "URGENT: Your account access has been restricted!",
        "body": "Dear Customer,\n\nWe detected suspicious login activity on your account from an unknown device in Moscow, Russia. To protect your financial security, your account has been temporarily restricted.\n\nYou must verify your identity within 24 hours to prevent permanent account suspension.\n\nClick the link below to verify your login credentials:\nhttp://login.paypal-security-update.com/restore-account\n\nThank you,\nPayPal Security Operations Team",
        "question": "Based on the email above, is this email legitimate or phishing, and what is the primary security red flag?",
        "options": [
            "Legitimate: It comes from PayPal's official security team protecting your funds.",
            "Phishing: The sender domain 'paypal-security-update.com' is a lookalike/spoofed domain, not the official 'paypal.com'.",
            "Legitimate: The 24-hour urgency proves it is an authentic security emergency.",
            "Phishing: PayPal never sends emails to users under any circumstances."
        ],
        "correct_answer": 1,
        "red_flag": "Lookalike Domain & Artificial Urgency",
        "explanation": "Official PayPal emails only originate from 'paypal.com'. Attackers register lookalike domains like 'paypal-security-update.com' (typosquatting) and use panic-inducing language (24-hour deadline) to force victims into entering credentials without inspecting the URL."
    },
    {
        "id": 2,
        "category": "Legitimate Notification",
        "sender": "GitHub Security <support@github.com>",
        "subject": "[GitHub] A new personal access token was generated",
        "body": "Hi Developer,\n\nA new personal access token (classic) was recently created on your account.\n\nToken: fyp_model_deploy\nCreated from IP: 175.143.20.12 (Kuala Lumpur, Malaysia)\nTimestamp: 2026-11-10 09:15 UTC\n\nIf you generated this token, no further action is required. If you did not generate this token, please visit your account settings at https://github.com/settings/tokens to revoke it immediately.\n\nGitHub Support Team",
        "question": "Analyze this GitHub security notification. What is the correct classification?",
        "options": [
            "Phishing: It contains an IP address which is always malicious.",
            "Phishing: You should never receive security notifications via email.",
            "Legitimate: Authentic sender domain (@github.com), legitimate HTTPS URL, and does not ask for your password.",
            "Phishing: It threatens account deletion if you do not click immediately."
        ],
        "correct_answer": 2,
        "red_flag": "None (Legitimate Email)",
        "explanation": "This email is legitimate. The sender domain matches github.com, it links directly to the authentic HTTPS GitHub settings page, contains no false urgency, and asks you to revoke tokens only if you did not recognize the action."
    },
    {
        "id": 3,
        "category": "Internal IT Impersonation",
        "sender": "Campus IT Helpdesk <it-support@university-portal365.net>",
        "subject": "Action Required: Campus Password Expiration Notice",
        "body": "Attention Faculty & Students,\n\nYour institutional Microsoft 365 password will expire in 2 hours. Failure to update your password will result in immediate termination of all campus email and portal access.\n\nPlease retain your current password by confirming your credentials here:\nhttp://192.168.1.105:8080/campus/auth-update.html\n\nIT Infrastructure Services",
        "question": "What is the most dangerous indicator proving this email is a phishing attempt?",
        "options": [
            "The email is sent to both faculty and students.",
            "The verification link points to an unprotected raw IP address (192.168.1.105:8080) rather than the institutional domain.",
            "The email was sent during regular operating hours.",
            "The term 'Action Required' is only used by legitimate campus IT."
        ],
        "correct_answer": 1,
        "red_flag": "Raw IP Address Link & Institutional Spoofing",
        "explanation": "Legitimate institutional portals always use their verified domain name with valid SSL certificates. Phishers frequently host credential harvesters on raw IP addresses or temporary ports like :8080."
    },
    {
        "id": 4,
        "category": "Business Email Compromise (BEC)",
        "sender": "Prof. David Johnson - Dean <dean.office.exec@gmail.com>",
        "subject": "Confidential Request - Are you on campus right now?",
        "body": "Good morning,\n\nI am currently in an urgent board meeting and cannot take phone calls. I need you to assist me with a time-sensitive confidential matter. We need to purchase 5 Apple Gift Cards ($100 each) for an external visiting research panel.\n\nPlease purchase these immediately from the nearest store and reply with photos of the back codes. I will reimburse you by this afternoon.\n\nSent from my iPhone\nProf. David Johnson",
        "question": "What social engineering technique is being demonstrated in this scenario?",
        "options": [
            "Ransomware encryption vector.",
            "CEO / Dean Impersonation (Business Email Compromise) using an external free email address (@gmail.com) and authority pressure.",
            "A standard university procurement procedure.",
            "Distributed Denial of Service (DDoS) communication."
        ],
        "correct_answer": 1,
        "red_flag": "Authority Impersonation & Gift Card Request",
        "explanation": "This is a classic Business Email Compromise (BEC) attack. Attackers exploit authority (Dean/CEO) and urgency, claiming to be in a meeting so you cannot verify by phone, requesting non-traceable gift cards."
    },
    {
        "id": 5,
        "category": "Malicious Attachment",
        "sender": "Human Resources Division <hr-payroll@phishguard-internal.com>",
        "subject": "Revised Q4 Staff Compensation & Bonus Matrix",
        "body": "Dear Employee,\n\nPlease find attached the finalized Year-End Performance Compensation and Bonus Matrix for your department.\n\nAttachment: Q4_Staff_Bonus_Summary.xlsm (Macro-Enabled Worksheet)\n\nNote: You must click 'Enable Macros' or 'Enable Content' at the top of Microsoft Excel to calculate your personal bonus tier.\n\nHuman Resources Department",
        "question": "Why is the instruction to 'Enable Macros' a major security red flag?",
        "options": [
            "Macros are required by law for all financial spreadsheets.",
            "Macros in Microsoft Office documents (.xlsm, .docm) can execute malicious VBA code that installs spyware or ransomware.",
            "Macros only work on Linux operating systems.",
            "Enabling macros improves computer performance and battery life."
        ],
        "correct_answer": 1,
        "red_flag": "Macro-Enabled Attachment (.xlsm)",
        "explanation": "Malicious attachments (especially .xlsm and .docm) frequently contain weaponized VBA macros. Phishers use bait like 'bonus amounts' to trick victims into enabling macros, which silently executes malicious payloads."
    },
    {
        "id": 6,
        "category": "Package Delivery Scams",
        "sender": "Express Parcel Delivery <tracking@express-dhl-parcel-notification.com>",
        "subject": "Delivery Exception: Package #MY-8842109 could not be delivered",
        "body": "Hello,\n\nOur courier attempted to deliver your parcel on November 9, but the shipping address was incomplete. A redelivery fee of $1.99 is required to reschedule.\n\nUpdate your delivery address and pay the fee here:\nhttps://express-dhl-parcel-notification.com/pay-fee\n\nFailure to pay within 48 hours will result in parcel return to sender.",
        "question": "How should a user safely verify whether this delivery notification is genuine?",
        "options": [
            "Immediately click the link and pay the $1.99 fee before the package is returned.",
            "Reply to the email asking the courier to deliver to a neighbor.",
            "Do not click the link; instead, independently open the official courier website (e.g., dhl.com) and search the tracking number.",
            "Forward the email to all colleagues to check if it belongs to them."
        ],
        "correct_answer": 2,
        "red_flag": "Smishing/Phishing Courier Scam & Micro-Fee Trap",
        "explanation": "Courier phishing scams lure victims with a nominal fee ($1.99) to harvest full credit card details. Never click links in unexpected parcel notifications; navigate directly to the courier's official app or portal."
    },
    {
        "id": 7,
        "category": "Legitimate Security Alert",
        "sender": "Google Security Team <no-reply@accounts.google.com>",
        "subject": "Security alert for your linked Google Account",
        "body": "Your Google Account was recently accessed from a new Windows device.\n\nDevice: Windows 11 Chrome\nLocation: Kuala Lumpur, Malaysia\nTime: 10 Nov 2026, 04:30 UTC\n\nIf this was you, you don't need to do anything. If this wasn't you, review your devices:\nhttps://myaccount.google.com/device-activity\n\nGoogle LLC, 1600 Amphitheatre Parkway, Mountain View, CA",
        "question": "Which characteristic confirms this Google alert is safe and authentic?",
        "options": [
            "The link points to the official Google domain (myaccount.google.com) and sender is @accounts.google.com.",
            "It asks you to reply with your password to secure the account.",
            "It gives you 5 minutes before your Gmail account is permanently deleted.",
            "It contains an attached ZIP file with login logs."
        ],
        "correct_answer": 0,
        "red_flag": "None (Authentic Google Alert)",
        "explanation": "Legitimate Google security alerts arrive from @accounts.google.com, link exclusively to myaccount.google.com, and never demand password submission via reply or attachment."
    },
    {
        "id": 8,
        "category": "Cloud Quota Phishing",
        "sender": "Cloud Admin <storage-warning@msoft-storage-online.net>",
        "subject": "Final Notice: Your mailbox storage is 99% full - incoming emails blocked",
        "body": "Warning: Your cloud email mailbox has reached 99.8% capacity. As a result, 14 incoming messages are currently pending delivery.\n\nTo expand your storage allocation by 25GB free of charge and receive pending messages, validate your account:\nhttp://portal-login.msoft-storage-online.net/upgrade-quota\n\nSystem Administrator",
        "question": "What common psychological trigger does this phishing email exploit?",
        "options": [
            "Fear of missing out and fear of lost communications (Fear/Urgency).",
            "Sympathy and charitable donation requests.",
            "Physical health concerns.",
            "Academic scholarship interest."
        ],
        "correct_answer": 0,
        "red_flag": "Storage Quota Panic & False Free Offer",
        "explanation": "The 'Mailbox Full' attack exploits fear that the victim will miss important emails. Attackers provide a fake portal that captures login credentials under the guise of an 'upgrade'."
    },
    {
        "id": 9,
        "category": "Tax / Government Impersonation",
        "sender": "Inland Revenue Dept <refund@tax-refund-gov-portal.com>",
        "subject": "Annual Tax Assessment: You have an outstanding tax refund of $485.50",
        "body": "Dear Taxpayer,\n\nFollowing our annual financial reconciliation, you are entitled to a tax refund of $485.50. To receive your refund directly into your bank account, please complete the refund registration form.\n\nAccess Secure Tax Portal:\nhttps://tax-refund-gov-portal.com/claim-refund\n\nYou will need to provide your full legal name, ID number, and credit card CVV number for deposit verification.",
        "question": "Why is the request for a credit card CVV number a dead giveaway for phishing?",
        "options": [
            "Government agencies never refund money to citizens.",
            "Credit card CVV numbers are used exclusively to authorize charges, never to receive incoming refund deposits.",
            "Tax refunds can only be paid in physical gold coins.",
            "Tax refund emails must always be written in French."
        ],
        "correct_answer": 1,
        "red_flag": "CVV Requested for Refund & Fake Gov Domain",
        "explanation": "A CVV (Card Verification Value) is a card security code used solely to authorize payments/charges. It is never required to receive a direct deposit or refund."
    },
    {
        "id": 10,
        "category": "Mismatched Hyperlinks",
        "sender": "University Library Services <library@university.edu>",
        "subject": "Library Book Return Overdue Notice",
        "body": "Dear Student,\n\nOur records show that your borrowed textbook 'Computer Networks 6th Ed' is 5 days overdue. A fine of $5.00 has been added to your student account.\n\nYou can renew your loan or clear the fine online by logging into the Library Portal: <a href='http://evil-attacker-site.com/steal-creds'>https://library.university.edu/student-portal</a>\n\nUniversity Library Circulation Desk",
        "question": "When examining this email, the displayed text reads 'https://library.university.edu/student-portal', but the actual destination link points to 'http://evil-attacker-site.com/steal-creds'. What technique is this?",
        "options": [
            "Hyperlink Spoofing (Mismatched Display Text vs. Actual Destination URL).",
            "Domain Name System (DNS) amplification.",
            "Cross-Site Scripting (XSS).",
            "Buffer Overflow Attack."
        ],
        "correct_answer": 0,
        "red_flag": "Mismatched Anchor Text vs Actual URL",
        "explanation": "HTML allows the clickable text (anchor text) to say one thing while the 'href' attribute navigates to an entirely different malicious server. Users must always hover over links to inspect the true URL before clicking."
    }
]


# =====================================================================
# Helper: Assign Awareness Performance Tier Based on Quiz Score
# =====================================================================
def get_awareness_tier(score, total=10):
    """Return awareness tier metadata and security feedback for a given score."""
    pct = (score / total) * 100
    if pct >= 90:
        return {
            "tier": "Cybersecurity Sentinel",
            "badge_color": "emerald",
            "grade": "A+",
            "status": "Advanced Awareness",
            "message": "Outstanding vigilance! You successfully recognized deceptive domains, credential traps, and weaponized macros."
        }
    elif pct >= 70:
        return {
            "tier": "Vigilant Defender",
            "badge_color": "indigo",
            "grade": "B",
            "status": "Proficient Awareness",
            "message": "Good job! You can identify most common phishing attacks, but remain alert for subtle hyperlink mismatches."
        }
    elif pct >= 50:
        return {
            "tier": "Security Apprentice",
            "badge_color": "amber",
            "grade": "C",
            "status": "Developing Awareness",
            "message": "Moderate awareness. Review the educational materials to better recognize lookalike domains and social engineering tactics."
        }
    else:
        return {
            "tier": "High Vulnerability",
            "badge_color": "red",
            "grade": "D",
            "status": "Needs Immediate Training",
            "message": "High risk of falling for phishing scams. We strongly advise studying the red-flag guidelines before reviewing your email."
        }


# =====================================================================
# Route 1: /awareness/quiz - Interactive Security Awareness Quiz
# =====================================================================
@awareness_bp.route('/quiz')
def quiz_home():
    """
    Quiz entry page:
    - Verify user authentication
    - Fetch user's latest and best historical quiz scores
    - Display 10 simulated phishing email scenarios
    """
    if not session.get('is_authenticated'):
        flash('Please sign in to access the Phishing Cybersecurity Quiz.', 'warning')
        return redirect(url_for('auth.login'))

    user_id = session.get('user_id')
    user_record = User.query.get(user_id)

    # Fetch latest and highest quiz records
    last_quiz = QuizResult.query.filter_by(user_id=user_id).order_by(QuizResult.completed_at.desc()).first()
    best_quiz = QuizResult.query.filter_by(user_id=user_id).order_by(QuizResult.score.desc()).first()

    return render_template('awareness/quiz.html',
                           questions=QUIZ_QUESTIONS,
                           last_quiz=last_quiz,
                           best_quiz=best_quiz,
                           total_questions=len(QUIZ_QUESTIONS))


# =====================================================================
# Route 2: /awareness/submit - Grade Quiz & Persist Result
# =====================================================================
@awareness_bp.route('/submit', methods=['POST'])
def submit_quiz():
    """
    Grade quiz submission and persist results:
    1. Parse submitted multiple-choice answers
    2. Compute score and per-question breakdown
    3. Save record to QuizResult table
    4. Write audit log entry (ActivityLog)
    5. Redirect to quiz result summary page
    """
    if not session.get('is_authenticated'):
        flash('Please sign in to submit your quiz answers.', 'warning')
        return redirect(url_for('auth.login'))

    user_id = session.get('user_id')
    user_email = session.get('email', 'unknown')
    client_ip = request.remote_addr or '127.0.0.1'

    score = 0
    total = len(QUIZ_QUESTIONS)
    results_detail = []

    # Grade each quiz question
    for q in QUIZ_QUESTIONS:
        qid = q["id"]
        submitted_val = request.form.get(f'q_{qid}')
        user_choice = int(submitted_val) if (submitted_val is not None and submitted_val.isdigit()) else -1
        is_correct = (user_choice == q["correct_answer"])

        if is_correct:
            score += 1

        results_detail.append({
            "id": qid,
            "category": q["category"],
            "sender": q["sender"],
            "subject": q["subject"],
            "body": q["body"],
            "question": q["question"],
            "options": q["options"],
            "correct_answer": q["correct_answer"],
            "user_choice": user_choice,
            "is_correct": is_correct,
            "red_flag": q["red_flag"],
            "explanation": q["explanation"]
        })

    # Store compact answer map in session to stay well within cookie size limits
    user_choices_dict = {str(item["id"]): item["user_choice"] for item in results_detail}
    session['quiz_user_choices'] = user_choices_dict

    # Persist quiz score and selected answers into SQLite quiz_results table
    new_result = QuizResult(
        user_id=user_id,
        score=score,
        total_questions=total,
        user_answers=json.dumps(user_choices_dict),
        completed_at=datetime.utcnow()
    )

    try:
        db.session.add(new_result)
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        print(f"[ERROR in QuizResult commit]: {e}")
        flash('Database error while recording quiz result.', 'danger')
        return redirect(url_for('awareness.quiz_home'))

    # Compute awareness tier
    tier_info = get_awareness_tier(score, total)

    # Record security audit log
    log_action_by_email(user_email, f'Completed Security Quiz - Score: {score}/{total} ({tier_info["tier"]})', client_ip)

    return redirect(url_for('awareness.view_result', result_id=new_result.id))


# =====================================================================
# Route 3: /awareness/result/<id> - Quiz Result & Red-Flag Review
# =====================================================================
@awareness_bp.route('/result/<int:result_id>')
def view_result(result_id):
    """
    Quiz result page:
    - Shows score, percentage, tier badge, and security feedback
    - Displays per-question email breakdown and red-flag explanations
    - Supports reviewing persisted historical quiz attempts
    """
    if not session.get('is_authenticated'):
        flash('Please sign in to view quiz results.', 'warning')
        return redirect(url_for('auth.login'))

    user_id = session.get('user_id')
    user_role = session.get('role', 'customer')

    # Fetch quiz result record
    record = QuizResult.query.get_or_404(result_id)

    # Access control: users can view only their own results; Admin/Staff can view any
    if user_role not in ['admin', 'staff'] and record.user_id != user_id:
        flash('Unauthorized access to this quiz result.', 'danger')
        return redirect(url_for('dashboard.customer_dashboard'))

    tier_info = get_awareness_tier(record.score, record.total_questions)
    user_record = User.query.get(record.user_id)

    # Deserialize persisted user answers from database
    user_choices = {}
    if record.user_answers:
        try:
            user_choices = json.loads(record.user_answers)
        except Exception as json_err:
            user_choices = {}

    # Fallback to session answers if legacy DB record has empty user_answers
    if not user_choices:
        user_choices = session.get('quiz_user_choices', {})

    quiz_detail = []
    for q in QUIZ_QUESTIONS:
        qid = q["id"]
        u_choice = user_choices.get(str(qid), -1)
        is_corr = (u_choice == q["correct_answer"]) if u_choice != -1 else False
        quiz_detail.append({
            "id": qid,
            "category": q["category"],
            "sender": q["sender"],
            "subject": q["subject"],
            "body": q["body"],
            "question": q["question"],
            "options": q["options"],
            "correct_answer": q["correct_answer"],
            "user_choice": u_choice,
            "is_correct": is_corr,
            "red_flag": q["red_flag"],
            "explanation": q["explanation"]
        })

    return render_template('awareness/quiz_result.html',
                           record=record,
                           tier_info=tier_info,
                           user_record=user_record,
                           quiz_detail=quiz_detail,
                           total_questions=record.total_questions)


# =====================================================================
# Route 4: /awareness/materials - Phishing Prevention Study Guide
# =====================================================================
@awareness_bp.route('/materials')
def educational_materials():
    """Phishing identification and prevention reference guide."""
    if not session.get('is_authenticated'):
        flash('Please sign in to access Phishing Educational Materials.', 'warning')
        return redirect(url_for('auth.login'))
    return render_template('awareness/materials.html')


# =====================================================================
# Route 5: /awareness/history - Personal Quiz Attempt History
# =====================================================================
@awareness_bp.route('/history')
def quiz_history():
    """List all past quiz attempts for the currently logged-in user."""
    if not session.get('is_authenticated'):
        flash('Please sign in to view your quiz evaluation history.', 'warning')
        return redirect(url_for('auth.login'))

    user_id = session.get('user_id')
    user_role = session.get('role', 'customer')

    records = QuizResult.query.filter_by(user_id=user_id).order_by(QuizResult.completed_at.desc()).all()

    history_items = []
    for rec in records:
        t_info = get_awareness_tier(rec.score, rec.total_questions)
        history_items.append({
            'id': rec.id,
            'score': rec.score,
            'total_questions': rec.total_questions,
            'percentage': round((rec.score / rec.total_questions) * 100),
            'tier': t_info['tier'],
            'grade': t_info['grade'],
            'badge_color': t_info['badge_color'],
            'completed_at': rec.completed_at
        })

    best_score = max((r.score for r in records), default=0) if records else 0

    return render_template('awareness/quiz_history.html',
                           history_items=history_items,
                           total_attempts=len(records),
                           best_score=best_score)

