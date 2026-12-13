import json
import os
from datetime import datetime
from flask import (
    Blueprint,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from blueprints.auth import log_action_by_email
from models.models import DetectionHistory, db
from utils.eml_forensics import (
    MAX_BATCH_CSV_ROWS,
    MAX_BATCH_EML_FILES,
    analyze_eml_bytes,
    analyze_mixed_batch,
)

# =====================================================================
# Module 7 Blueprint: Unified .eml & Batch Email Forensics
# Prefix: /forensics
# Auto-detects Single .eml (Deep Forensics) vs Multi .eml / .csv (Batch Triage)
# =====================================================================

forensics_bp = Blueprint('forensics', __name__, url_prefix='/forensics')


def _require_auth():
    if not session.get('is_authenticated'):
        flash('Please sign in to access Email Forensics.', 'warning')
        return False
    return True


def _render_page(eml_report=None, batch_report=None, saved_record_id=None):
    return render_template(
        'forensics/eml_scanner.html',
        user_name=session.get('username', 'User'),
        user_role=session.get('role', 'customer'),
        eml_report=eml_report,
        batch_report=batch_report,
        saved_record_id=saved_record_id,
        max_batch_eml=MAX_BATCH_EML_FILES,
        max_batch_csv=MAX_BATCH_CSV_ROWS,
    )


@forensics_bp.route('/', methods=['GET'])
def index():
    """Unified Module 7 Email Forensics & Batch Triage page."""
    if not _require_auth():
        return redirect(url_for('auth.login'))
    return _render_page()


@forensics_bp.route('/scan', methods=['POST'])
@forensics_bp.route('/scan-eml', methods=['POST'])
@forensics_bp.route('/scan-batch', methods=['POST'])
def scan():
    """
    Unified upload handler:
      - 1 single .eml file  -> Deep Single .eml Forensics (Header Auth + 3-Layer Attachments + SHA-256)
      - 2+ .eml files or any .csv (or mixed .eml + .csv) -> Bounded Enterprise Batch Triage
    """
    if not _require_auth():
        return redirect(url_for('auth.login'))

    save_to_history = request.form.get('save_history', '1') == '1'

    try:
        # Accept files from unified 'upload_files' input (and legacy names for backwards compatibility)
        uploaded_files = (
            request.files.getlist('upload_files')
            or request.files.getlist('batch_files')
            or ([request.files.get('eml_file')] if request.files.get('eml_file') else [])
        )
        uploaded_files = [f for f in uploaded_files if f and f.filename]

        if not uploaded_files:
            flash('Please select or drop .eml and/or .csv files to analyze.', 'warning')
            return redirect(url_for('forensics.index'))

        eml_tuples = []
        csv_tuples = []
        ignored = []

        for uf in uploaded_files:
            fname = os.path.basename(uf.filename)
            low = fname.lower()
            if low.endswith('.eml'):
                eml_tuples.append((fname, uf.read()))
            elif low.endswith('.csv'):
                csv_tuples.append((fname, uf.read()))
            else:
                ignored.append(fname)

        if not eml_tuples and not csv_tuples:
            flash('Only .eml and .csv files are supported.', 'danger')
            return redirect(url_for('forensics.index'))

        if ignored:
            flash(f"Skipped unsupported file(s): {', '.join(ignored[:5])}", 'warning')

        user_email = session.get('email', 'unknown')
        client_ip = request.remote_addr or '127.0.0.1'

        # Case 1: Exactly 1 .eml file (and no CSV) -> Deep Single .eml Forensic Report
        if len(eml_tuples) == 1 and not csv_tuples:
            filename, raw_bytes = eml_tuples[0]
            report = analyze_eml_bytes(raw_bytes, source_filename=filename)

            saved_record_id = None
            if save_to_history:
                user_id = session.get('user_id')
                svm_vote = report['ml_metrics']['svm_vote']
                snippet_src = report['parsed']['body_full'] or report['parsed']['subject']
                eml_findings = [
                    (
                        f"Score Breakdown: Base 60-20-20 Hybrid = {report['ml_metrics']['base_hybrid_score']}/100 "
                        f"(SVM Prob: {report['ml_metrics']['svm_prob_pct']}%) + Header Auth (+{report['authentication']['auth_penalty']}) "
                        f"+ Attachments (+{report['attachment_penalty']}) = {report['final_score']}/100"
                    )
                ]
                for chk in report['authentication']['independent_checks']:
                    if chk['status'] == 'FAIL':
                        eml_findings.append(f"Auth FAIL — {chk['name']}: {chk['detail']}")
                hdr_rep = report['authentication']['header_reported']
                for proto_lbl, proto_val in [('SPF', hdr_rep['spf']), ('DKIM', hdr_rep['dkim']), ('DMARC', hdr_rep['dmarc'])]:
                    if proto_val in ('FAIL', 'SOFTFAIL'):
                        eml_findings.append(f"Header-Reported {proto_lbl}: {proto_val}")
                for att in report['attachments']:
                    if att['severity'] in ('CRITICAL', 'HIGH', 'MEDIUM'):
                        eml_findings.append(f"Attachment [{att['severity']}] {att['filename']}: {att['flags'][0]}")
                if len(eml_findings) == 1:
                    eml_findings.append("EML Forensics: All header alignment & attachment binary checks passed.")

                new_rec = DetectionHistory(
                    user_id=user_id,
                    email_subject=f"[EML] {report['parsed']['subject']}"[:255],
                    email_sender=(report['parsed']['from_addr'] or 'Unknown Sender')[:120],
                    email_snippet=snippet_src[:500],
                    risk_score=float(report['final_score']),
                    risk_level=report['final_level'],
                    rf_prediction=svm_vote,
                    svm_prediction=svm_vote,
                    lr_prediction=svm_vote,
                    final_prediction=report['final_prediction'],
                    forensic_notes=json.dumps(eml_findings, ensure_ascii=False),
                    scanned_at=datetime.utcnow(),
                )
                db.session.add(new_rec)
                db.session.commit()
                saved_record_id = new_rec.id

            log_action_by_email(
                user_email,
                f"EML Forensics Scan ({filename}): {report['final_level']} ({report['final_score']}/100)",
                client_ip,
            )
            return _render_page(eml_report=report, saved_record_id=saved_record_id)

        # Case 2: Multiple .eml files and/or .csv files -> Unified Batch Triage Report
        batch_report = analyze_mixed_batch(eml_tuples, csv_tuples)

        if save_to_history:
            user_id = session.get('user_id')
            created_pairs = []
            for row in batch_report['rows']:
                if row['final_level'] == 'ERROR':
                    row['record_id'] = None
                    continue
                prefix = '[EML]' if row['auth_status'] != 'N/A (CSV)' else '[CSV]'
                new_rec = DetectionHistory(
                    user_id=user_id,
                    email_subject=f"{prefix} {row['subject']}"[:255],
                    email_sender=(row['sender'] or 'Unknown Sender')[:120],
                    email_snippet=(row.get('body_snippet') or row['subject'])[:500],
                    risk_score=float(row['final_score']),
                    risk_level=row['final_level'],
                    rf_prediction=row.get('svm_vote', 0),
                    svm_prediction=row.get('svm_vote', 0),
                    lr_prediction=row.get('svm_vote', 0),
                    final_prediction=row.get('final_prediction', 0),
                    forensic_notes=json.dumps(row.get('error_notes') or [], ensure_ascii=False),
                    scanned_at=datetime.utcnow(),
                )
                db.session.add(new_rec)
                created_pairs.append((row, new_rec))
            if created_pairs:
                db.session.commit()
                for row, rec in created_pairs:
                    row['record_id'] = rec.id
        else:
            for row in batch_report['rows']:
                row['record_id'] = None

        log_action_by_email(
            user_email,
            f"Batch Forensics ({batch_report['mode']}): {batch_report['total']} scanned, {batch_report['high_count']} HIGH RISK",
            client_ip,
        )
        return _render_page(batch_report=batch_report)

    except Exception as exc:
        db.session.rollback()
        flash(f'Forensic analysis error: {str(exc)}', 'danger')
        return redirect(url_for('forensics.index'))
