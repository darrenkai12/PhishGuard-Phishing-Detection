import hashlib
import json
import re
import secrets
import threading
import time
from collections import deque
from datetime import datetime
from functools import wraps
from urllib.parse import urlparse

from flask import Blueprint, current_app, flash, jsonify, redirect, request, session, url_for, g
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from models.models import db, User, DetectionHistory
from utils.activity_logger import log_action_by_email
from utils.feature_extractor import clean_email_text, extract_url_features, extract_header_features
from utils.model_loader import get_model_and_vectorizer
from utils.url_analyzer import analyze_url, detect_typosquatting
from utils.xai_explainer import explain_email_text
from cv_and_risk_engine import calculate_hybrid_risk
from blueprints.detection import _build_heuristic_findings

# =====================================================================
# Module 9 (Part 1): Secure Browser Extension REST API Blueprint
# Prefix: /api/extension
#
# Security Guardrails:
#   1. Per-user X-API-Key authentication (generated in /auth/profile,
#      zero hardcoded secrets in extension source code)
#   2. Strict 100 KB payload cap per request (413 JSON)
#   3. Thread-safe sliding-window rate limiter: 20 req / 60s (429 JSON)
#   4. Strict CORS origin validation (extension origins + local/same-host)
#   5. Reuses cached TF-IDF + Linear SVM + 60-20-20 + XAI + URL engines
#      and syncs scans directly into DetectionHistory
# =====================================================================

extension_api_bp = Blueprint('extension_api', __name__, url_prefix='/api/extension')

MAX_API_PAYLOAD_BYTES = 100 * 1024  # 100 KB
RATE_LIMIT_MAX_REQUESTS = 20
RATE_LIMIT_WINDOW_SECONDS = 60.0

_rate_limit_lock = threading.Lock()
_rate_limit_buckets = {}

_handoff_lock = threading.Lock()
_consumed_handoff_nonces = deque(maxlen=500)
_consumed_handoff_set = set()
HANDOFF_TICKET_MAX_AGE_SECONDS = 180  # 3 minutes

_URL_EXTRACT_RE = re.compile(r'https?://[^\s<>"\')]+', re.IGNORECASE)


def _token_fingerprint(api_token):
    return hashlib.sha256((api_token or '').encode('utf-8')).hexdigest()[:16]


def _create_report_handoff_ticket(user, record_id):
    """Issue a short-lived signed single-use ticket for seamless report opening."""
    serializer = URLSafeTimedSerializer(current_app.config['SECRET_KEY'], salt='pg-ext-report-handoff')
    return serializer.dumps({
        'uid': int(user.id),
        'rid': int(record_id),
        'tfp': _token_fingerprint(user.api_token),
        'n': secrets.token_urlsafe(12),
    })


def _consume_handoff_nonce(nonce):
    with _handoff_lock:
        if nonce in _consumed_handoff_set:
            return False
        if len(_consumed_handoff_nonces) == _consumed_handoff_nonces.maxlen:
            oldest = _consumed_handoff_nonces.popleft()
            _consumed_handoff_set.discard(oldest)
        _consumed_handoff_nonces.append(nonce)
        _consumed_handoff_set.add(nonce)
        return True


def _is_allowed_cors_origin(origin):
    """Allow browser extension origins, local dev Flask hosts, or exact same-host origin."""
    if not origin:
        return False
    origin_clean = origin.strip().rstrip('/')
    if origin_clean.startswith(('chrome-extension://', 'moz-extension://', 'edge-extension://')):
        return True
    if origin_clean in ('http://127.0.0.1:5000', 'http://localhost:5000'):
        return True
    same_host = (request.host_url or '').rstrip('/')
    if same_host and origin_clean == same_host:
        return True
    return False


@extension_api_bp.after_request
def _apply_extension_cors_headers(response):
    origin = request.headers.get('Origin', '').strip()
    if _is_allowed_cors_origin(origin):
        response.headers['Access-Control-Allow-Origin'] = origin
        response.headers['Access-Control-Allow-Headers'] = 'Content-Type, X-API-Key'
        response.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
        response.headers['Access-Control-Max-Age'] = '600'
        response.headers['Vary'] = 'Origin'
    return response


def _check_rate_limit(bucket_key):
    """
    Thread-safe sliding window rate limiter.
    Returns (allowed: bool, remaining: int, retry_after_seconds: int).
    """
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS
    with _rate_limit_lock:
        q = _rate_limit_buckets.get(bucket_key)
        if q is None:
            q = deque()
            _rate_limit_buckets[bucket_key] = q

        while q and q[0] <= cutoff:
            q.popleft()

        if len(q) >= RATE_LIMIT_MAX_REQUESTS:
            retry_after = max(1, int(RATE_LIMIT_WINDOW_SECONDS - (now - q[0])) + 1)
            return False, 0, retry_after

        q.append(now)
        remaining = max(0, RATE_LIMIT_MAX_REQUESTS - len(q))
        return True, remaining, 0


def _require_api_key_and_guards(fn):
    """Enforce payload size cap (100 KB), X-API-Key authentication, and 20 req/min rate limit."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        # 1. Payload size guard (pre-parse + actual body check)
        content_length = request.content_length
        if content_length is not None and content_length > MAX_API_PAYLOAD_BYTES:
            return jsonify({
                'success': False,
                'error': 'payload_too_large',
                'message': f'Request payload exceeds the {MAX_API_PAYLOAD_BYTES // 1024} KB API limit.',
            }), 413

        raw_body = request.get_data(cache=True) or b''
        if len(raw_body) > MAX_API_PAYLOAD_BYTES:
            return jsonify({
                'success': False,
                'error': 'payload_too_large',
                'message': f'Request payload exceeds the {MAX_API_PAYLOAD_BYTES // 1024} KB API limit.',
            }), 413

        # 2. Per-user X-API-Key authentication
        api_key = (request.headers.get('X-API-Key') or '').strip()
        if not api_key or not api_key.startswith('pg_live_') or len(api_key) < 24:
            return jsonify({
                'success': False,
                'error': 'unauthorized',
                'message': 'Missing or invalid X-API-Key. Generate your personal token in PhishGuard Profile Settings.',
            }), 401

        user = User.query.filter_by(api_token=api_key, is_active=True).first()
        if not user:
            return jsonify({
                'success': False,
                'error': 'unauthorized',
                'message': 'Invalid or revoked X-API-Key. Please check or regenerate your token in Profile Settings.',
            }), 401

        # 3. Sliding-window rate limit (20 req / 60s per user + IP)
        client_ip = request.remote_addr or '127.0.0.1'
        allowed, remaining, retry_after = _check_rate_limit(f'u{user.id}:{client_ip}')
        if not allowed:
            resp = jsonify({
                'success': False,
                'error': 'rate_limit_exceeded',
                'message': f'Rate limit exceeded ({RATE_LIMIT_MAX_REQUESTS} requests/minute). Please retry in {retry_after}s.',
                'retry_after_seconds': retry_after,
            })
            resp.status_code = 429
            resp.headers['Retry-After'] = str(retry_after)
            return resp

        g.api_user = user
        g.api_client_ip = client_ip
        g.api_rate_remaining = remaining
        return fn(*args, **kwargs)

    return wrapper


def _extract_email_domain(sender_str):
    if not sender_str:
        return ''
    match = re.search(r'@([A-Za-z0-9.-]+\.[A-Za-z]{2,})', sender_str)
    return match.group(1).lower() if match else ''


def _collect_typosquatting_alerts(sender, body):
    """Run Module 8 Levenshtein brand typosquatting detection on sender domain & extracted body URLs."""
    alerts = []
    seen_hosts = set()

    sender_domain = _extract_email_domain(sender)
    if sender_domain:
        seen_hosts.add(sender_domain)
        res = detect_typosquatting(sender_domain)
        if res['status'] in ('TYPOSQUATTING', 'IMPERSONATION'):
            alerts.append({
                'source': 'sender_domain',
                'host': sender_domain,
                'status': res['status'],
                'matched_brand': res['matched_brand'],
                'official_domain': res['official_domain'],
                'edit_distance': res['edit_distance'],
                'detail': res['detail'],
            })

    for raw_url in _URL_EXTRACT_RE.findall(body or '')[:8]:
        try:
            host = (urlparse(raw_url).hostname or '').lower().strip('.')
        except Exception:
            host = ''
        if not host or host in seen_hosts:
            continue
        seen_hosts.add(host)
        res = detect_typosquatting(host)
        if res['status'] in ('TYPOSQUATTING', 'IMPERSONATION'):
            alerts.append({
                'source': 'body_url',
                'host': host,
                'status': res['status'],
                'matched_brand': res['matched_brand'],
                'official_domain': res['official_domain'],
                'edit_distance': res['edit_distance'],
                'detail': res['detail'],
            })

    return alerts


# =====================================================================
# ROUTE 1: GET /api/extension/ping — Verify Connection & API Key
# =====================================================================
@extension_api_bp.route('/ping', methods=['GET', 'OPTIONS'])
def api_ping():
    if request.method == 'OPTIONS':
        return ('', 204)
    return _api_ping_authenticated()


@_require_api_key_and_guards
def _api_ping_authenticated():
    user = g.api_user
    return jsonify({
        'success': True,
        'service': 'PhishGuard REST API',
        'version': '1.0',
        'username': user.username,
        'email': user.email,
        'role': user.role,
        'engine': 'TF-IDF + Linear SVM (60-20-20 Hybrid + XAI)',
        'rate_limit_remaining': g.api_rate_remaining,
    }), 200


# =====================================================================
# ROUTE 2: POST /api/extension/scan — Scan Opened Webmail Email
# =====================================================================
@extension_api_bp.route('/scan', methods=['POST', 'OPTIONS'])
def api_scan_email():
    if request.method == 'OPTIONS':
        return ('', 204)
    return _api_scan_email_authenticated()


@_require_api_key_and_guards
def _api_scan_email_authenticated():
    t0 = time.perf_counter()
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({
            'success': False,
            'error': 'invalid_json',
            'message': 'Request body must be a valid JSON object.',
        }), 400

    sender = str(payload.get('sender') or '').strip()[:255]
    subject = str(payload.get('subject') or '').strip()[:255]
    body = str(payload.get('body') or '').strip()
    page_url = str(payload.get('page_url') or '').strip()[:500]
    save_history = bool(payload.get('save_history', True))

    if not body and not subject:
        return jsonify({
            'success': False,
            'error': 'empty_content',
            'message': 'Email body or subject is required to run phishing analysis.',
        }), 400

    analysis_text = body if body else subject
    user = g.api_user

    try:
        # 1. Reuse cached TF-IDF Vectorizer + Linear SVM model
        model, vectorizer = get_model_and_vectorizer()
        tokens = clean_email_text(analysis_text)
        cleaned_str = ' '.join(tokens)
        tfidf_features = vectorizer.transform([cleaned_str])

        if hasattr(model, 'predict_proba'):
            text_prob = float(model.predict_proba(tfidf_features)[0][1])
        else:
            text_prob = 1.0 if int(model.predict(tfidf_features)[0]) == 1 else 0.0

        svm_vote = 1 if text_prob >= 0.5 else 0

        # 2. Extract URL & Header heuristic features (identical to Web Dashboard)
        url_features = extract_url_features(analysis_text)
        header_features = extract_header_features(sender, sender, subject)

        # 3. Compute exact 60-20-20 Hybrid Risk Score
        risk_level, risk_score = calculate_hybrid_risk(text_prob, url_features, header_features)
        final_prediction = 1 if (risk_score >= 50.0 or risk_level in ['MEDIUM RISK', 'HIGH RISK']) else 0

        # 4. Build Key Findings + Brand Typosquatting alerts + XAI top drivers
        findings = _build_heuristic_findings(url_features, header_features, text_prob)
        typo_alerts = _collect_typosquatting_alerts(sender, analysis_text)
        for alert in typo_alerts:
            findings.append(f"Brand Alert ({alert['status']}): {alert['detail']}")
        if page_url:
            findings.append(f"Captured via Browser Extension ({urlparse(page_url).hostname or 'webmail'})")

        xai_report = explain_email_text(analysis_text, top_k=5)

        # 5. Sync into DetectionHistory so user can open full Web Report & PDF
        record_id = None
        report_path = None
        open_report_path = None
        if save_history:
            ext_subject = f"[EXT] {subject}" if subject else "[EXT] (No Subject)"
            new_record = DetectionHistory(
                user_id=user.id,
                email_subject=ext_subject[:255],
                email_sender=(sender or 'Unknown Sender')[:120],
                email_snippet=analysis_text[:500],
                risk_score=float(risk_score),
                risk_level=risk_level,
                rf_prediction=svm_vote,
                svm_prediction=svm_vote,
                lr_prediction=svm_vote,
                final_prediction=final_prediction,
                forensic_notes=json.dumps(findings, ensure_ascii=False),
                scanned_at=datetime.utcnow(),
            )
            db.session.add(new_record)
            db.session.commit()
            record_id = new_record.id
            report_path = f'/detection/result/{new_record.id}'
            ticket = _create_report_handoff_ticket(user, new_record.id)
            open_report_path = f'/api/extension/open-report?ticket={ticket}'

        # 6. Security audit trail
        log_action_by_email(
            user.email,
            f'Extension API Email Scan: {risk_level} ({risk_score:.1f}/100)',
            g.api_client_ip,
        )

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return jsonify({
            'success': True,
            'record_id': record_id,
            'report_path': report_path,
            'open_report_path': open_report_path,
            'risk_score': round(float(risk_score), 1),
            'risk_level': risk_level,
            'verdict': 'PHISHING' if final_prediction == 1 else 'LEGITIMATE',
            'svm_prob_pct': round(text_prob * 100.0, 1),
            'findings': findings,
            'typosquatting_alerts': typo_alerts,
            'xai_top_phish': xai_report.get('phishing_drivers', []),
            'xai_top_safe': xai_report.get('safe_drivers', []),
            'elapsed_ms': elapsed_ms,
            'rate_limit_remaining': g.api_rate_remaining,
        }), 200

    except Exception as exc:
        db.session.rollback()
        print(f'[ERROR in /api/extension/scan]: {exc}')
        return jsonify({
            'success': False,
            'error': 'scan_failed',
            'message': 'An internal error occurred while analyzing the email.',
        }), 500


# =====================================================================
# ROUTE 3: POST /api/extension/scan-url — Scan Active Browser Tab URL
# =====================================================================
@extension_api_bp.route('/scan-url', methods=['POST', 'OPTIONS'])
def api_scan_url():
    if request.method == 'OPTIONS':
        return ('', 204)
    return _api_scan_url_authenticated()


@_require_api_key_and_guards
def _api_scan_url_authenticated():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({
            'success': False,
            'error': 'invalid_json',
            'message': 'Request body must be a valid JSON object.',
        }), 400

    raw_url = str(payload.get('url') or '').strip()
    run_live_probe = bool(payload.get('run_live_probe', True))

    if not raw_url:
        return jsonify({
            'success': False,
            'error': 'empty_url',
            'message': 'A valid http:// or https:// URL is required.',
        }), 400

    try:
        report = analyze_url(raw_url, source='url', run_live_probe=run_live_probe)
        report['source'] = 'Browser Extension Tab'
    except ValueError as ve:
        return jsonify({
            'success': False,
            'error': 'invalid_url',
            'message': str(ve),
        }), 400
    except Exception as exc:
        print(f'[ERROR in /api/extension/scan-url]: {exc}')
        return jsonify({
            'success': False,
            'error': 'url_scan_failed',
            'message': 'An internal error occurred while analyzing the URL.',
        }), 500

    log_action_by_email(
        g.api_user.email,
        f"Extension API URL Scan: {report['hostname']} -> {report['risk_level']} ({report['risk_score']}/100)",
        g.api_client_ip,
    )

    return jsonify({
        'success': True,
        'report': report,
        'rate_limit_remaining': g.api_rate_remaining,
    }), 200


# =====================================================================
# ROUTE 4: GET /api/extension/open-report — Seamless Report Handoff
# Validates a short-lived (3-min), HMAC-signed, single-use ticket issued
# during /api/extension/scan so clicking "Open Full Report" works without
# forcing a duplicate login when the user logged in on another host alias
# (e.g. localhost vs 127.0.0.1 vs LAN IP) or their cookie expired.
# =====================================================================
@extension_api_bp.route('/open-report', methods=['GET'])
def api_open_report():
    ticket = (request.args.get('ticket') or '').strip()
    if not ticket:
        flash('Missing report access ticket. Please sign in to view your scan history.', 'warning')
        return redirect(url_for('auth.login'))

    serializer = URLSafeTimedSerializer(current_app.config['SECRET_KEY'], salt='pg-ext-report-handoff')
    try:
        data = serializer.loads(ticket, max_age=HANDOFF_TICKET_MAX_AGE_SECONDS)
    except SignatureExpired:
        flash('This extension report link expired. Please sign in to view your scan history.', 'warning')
        return redirect(url_for('auth.login'))
    except BadSignature:
        flash('Invalid report link. Please sign in to continue.', 'danger')
        return redirect(url_for('auth.login'))

    uid = data.get('uid')
    rid = data.get('rid')
    tfp = data.get('tfp')
    nonce = data.get('n')

    # If the user is ALREADY signed in on this host as the ticket owner, open directly
    if session.get('is_authenticated') and session.get('user_id') == uid and rid:
        return redirect(url_for('detection.view_result', record_id=int(rid)))

    if not nonce or not _consume_handoff_nonce(nonce):
        flash('This one-time report link was already used. Please sign in to view your scan history.', 'info')
        return redirect(url_for('auth.login'))

    user = User.query.filter_by(id=uid, is_active=True).first()
    if not user or not user.api_token or _token_fingerprint(user.api_token) != tfp:
        flash('API key is no longer valid. Please sign in to continue.', 'warning')
        return redirect(url_for('auth.login'))

    record = DetectionHistory.query.filter_by(id=rid, user_id=user.id).first()
    if not record:
        flash('Scan record not found.', 'danger')
        return redirect(url_for('dashboard.customer_dashboard'))

    # Establish authenticated web session cleanly for this verified API-key owner
    session.permanent = True
    session['is_authenticated'] = True
    session['user_id'] = user.id
    session['username'] = user.username
    session['email'] = user.email
    session['role'] = user.role

    log_action_by_email(
        user.email,
        f'Opened Extension Report via Signed Handoff (#{record.id})',
        request.remote_addr or '127.0.0.1',
    )
    return redirect(url_for('detection.view_result', record_id=record.id))
