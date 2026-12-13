from flask import Blueprint, flash, jsonify, redirect, render_template, request, session, url_for

from blueprints.auth import log_action_by_email
from utils.url_analyzer import analyze_url

# =====================================================================
# Module 8 (Part 2) Blueprint: Standalone URL & QR Code ("Quishing") Scanner
# Prefix: /url-scanner
# Note: QR decoding runs 100% client-side in the browser via jsQR;
#       only the extracted URL string is transmitted to Flask.
# =====================================================================

url_qr_bp = Blueprint('url_qr', __name__, url_prefix='/url-scanner')


def _is_authenticated():
    return bool(session.get('is_authenticated'))


@url_qr_bp.route('/', methods=['GET'])
def index():
    """Render the standalone URL & QR Code ("Quishing") Threat Scanner."""
    if not _is_authenticated():
        flash('Please sign in to access the URL & QR Threat Scanner.', 'warning')
        return redirect(url_for('auth.login'))

    return render_template(
        'url_qr/scanner.html',
        user_name=session.get('username', 'User'),
        user_role=session.get('role', 'customer'),
    )


@url_qr_bp.route('/analyze', methods=['POST'])
def analyze():
    """
    JSON API endpoint called by both Direct URL Input and Browser-side jsQR Decoder.
    Enforces session auth, 2048-char cap, SSRF protection, and 2s DNS/SSL budget.
    """
    if not _is_authenticated():
        return jsonify({'success': False, 'message': 'Authentication required. Please sign in.'}), 401

    payload = request.get_json(silent=True) or request.form or {}
    raw_url = (payload.get('url') or '').strip()
    source = (payload.get('source') or 'url').strip().lower()
    run_live_probe = str(payload.get('run_live_probe', 'true')).lower() in ('true', '1', 'yes', 'on')

    try:
        report = analyze_url(raw_url, source=source, run_live_probe=run_live_probe)

        user_email = session.get('email', 'unknown')
        client_ip = request.remote_addr or '127.0.0.1'
        tag = 'QR Quishing Scan' if source == 'qr' else 'URL Threat Scan'
        log_action_by_email(
            user_email,
            f"{tag} ({report['hostname']}): {report['risk_level']} ({report['risk_score']}/100)",
            client_ip,
        )
        return jsonify({'success': True, 'report': report})
    except ValueError as ve:
        return jsonify({'success': False, 'message': str(ve)}), 400
    except Exception as exc:
        return jsonify({'success': False, 'message': f'URL analysis error: {str(exc)}'}), 500
