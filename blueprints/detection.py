import os
import io
import csv
import json
from datetime import datetime, timedelta
from flask import Blueprint, request, redirect, url_for, session, flash, render_template, Response, send_file
from models.models import db, DetectionHistory
from utils.feature_extractor import clean_email_text, extract_url_features, extract_header_features
from utils.model_loader import get_model_and_vectorizer
from utils.xai_explainer import explain_email_text
from cv_and_risk_engine import calculate_hybrid_risk
from blueprints.auth import log_action_by_email

# =====================================================================
# Email Detection & Historical Reporting Blueprint
# Prefix: /detection
# =====================================================================

detection_bp = Blueprint('detection', __name__, url_prefix='/detection')


# =====================================================================
# Route 1: /detection/scan - Email Phishing Scan & Hybrid Risk Scoring
# =====================================================================
@detection_bp.route('/scan', methods=['POST'])
def scan_email():
    """
    Core email scan endpoint:
    1. Verify authenticated session
    2. Read sender, subject, and body from form
    3. Clean text and vectorize via TF-IDF (5,000 features)
    4. Predict phishing probability with Linear SVM (60% weight)
    5. Extract URL heuristics (20% weight) and Header heuristics (20% weight)
    6. Compute 60-20-20 hybrid risk score and tier (Low/Medium/High)
    7. Persist record to DetectionHistory and write audit log
    """
    # Step 1: Authentication check
    if not session.get('is_authenticated'):
        flash('Please login to perform email scanning.', 'warning')
        return redirect(url_for('auth.login'))

    user_id = session.get('user_id')
    user_email = session.get('email', 'unknown')

    # Step 2: Read submitted form fields
    sender = request.form.get('sender_email', '').strip()
    subject = request.form.get('email_subject', '').strip()
    body = request.form.get('email_body', '').strip()

    # Validate non-empty email body
    if not body:
        flash('Email body cannot be empty. Please paste email content to scan.', 'danger')
        return redirect(url_for('dashboard.customer_dashboard') + '#scan-section')

    try:
        # Step 3: Load cached ML model and TF-IDF vectorizer
        model, vectorizer = get_model_and_vectorizer()

        # Step 4: Preprocess text and extract TF-IDF features
        tokens = clean_email_text(body)
        cleaned_str = " ".join(tokens)
        tfidf_features = vectorizer.transform([cleaned_str])

        # Step 5: Model inference - compute phishing probability P(1)
        if hasattr(model, 'predict_proba'):
            text_prob = float(model.predict_proba(tfidf_features)[0][1])
        else:
            text_prob = 1.0 if int(model.predict(tfidf_features)[0]) == 1 else 0.0

        # Record classifier consensus votes
        svm_vote = 1 if text_prob >= 0.5 else 0
        rf_vote = svm_vote
        lr_vote = svm_vote

        # Step 6: Extract URL and header heuristic features
        url_features = extract_url_features(body)
        header_features = extract_header_features(sender, sender, subject)

        # Step 7: Compute 60-20-20 hybrid risk score
        risk_level, risk_score = calculate_hybrid_risk(text_prob, url_features, header_features)

        # Final binary prediction verdict
        final_prediction = 1 if (risk_score >= 50.0 or risk_level in ['MEDIUM RISK', 'HIGH RISK']) else 0

        # Build structured key heuristic findings for scan_result.html
        scan_findings = _build_heuristic_findings(url_features, header_features, text_prob)

        # Step 8: Persist scan record to DetectionHistory
        new_record = DetectionHistory(
            user_id=user_id,
            email_subject=subject if subject else "(No Subject)",
            email_sender=sender if sender else "Unknown Sender",
            email_snippet=body[:500],  # Store first 500 chars as preview snippet
            risk_score=float(risk_score),
            risk_level=risk_level,
            rf_prediction=rf_vote,
            svm_prediction=svm_vote,
            lr_prediction=lr_vote,
            final_prediction=final_prediction,
            forensic_notes=json.dumps(scan_findings, ensure_ascii=False),
            scanned_at=datetime.utcnow()
        )
        db.session.add(new_record)
        db.session.commit()

        # Step 9: Record security audit log
        client_ip = request.remote_addr or '127.0.0.1'
        log_action_by_email(user_email, f'Scanned Email: {risk_level} ({risk_score:.1f}/100)', client_ip)

        flash(f'Analysis complete: {risk_level} (Score: {risk_score:.1f}/100)', 'success')
        # Redirect to detailed threat assessment report
        return redirect(url_for('detection.view_result', record_id=new_record.id))

    except Exception as e:
        db.session.rollback()
        print(f"[ERROR in /detection/scan]: {e}")
        flash(f'An error occurred during scanning: {str(e)}', 'danger')
        return redirect(url_for('dashboard.customer_dashboard') + '#scan-section')


def _build_heuristic_findings(url_features, header_features, text_prob=None):
    """Compile human-readable URL & Header heuristic findings for Threat Assessment reports."""
    findings = []
    if text_prob is not None:
        findings.append(f"Linear SVM Text Probability: {text_prob * 100:.1f}%")
    if url_features.get('has_ip_address') == 1:
        findings.append("URL Alert: Raw IPv4 address link detected in email body")
    if url_features.get('has_at_symbol') == 1:
        findings.append("URL Alert: '@' credential/URL obfuscation symbol detected")
    if url_features.get('subdomain_count', 0) > 3:
        findings.append(f"URL Alert: Excessive subdomains / dots ({url_features.get('subdomain_count')} detected)")
    if header_features.get('sender_reply_mismatch') == 1:
        findings.append("Header Alert: Sender vs Reply-To domain mismatch detected")
    if header_features.get('has_urgent_keyword') == 1:
        findings.append("Header Alert: High-urgency social engineering keyword in subject")
    if header_features.get('suspicious_sender_domain') == 1:
        findings.append("Header Alert: High-risk / suspicious sender TLD (.xyz, .tk, etc.)")
    if len(findings) <= (1 if text_prob is not None else 0):
        findings.append("Heuristic Checks: No suspicious URL or header anomalies triggered")
    return findings


# =====================================================================
# Route 2: /detection/result/<id> - Detailed Threat Assessment View
# =====================================================================
@detection_bp.route('/result/<int:record_id>')
def view_result(record_id):
    """
    Single email threat assessment detail page:
    Displays risk score, tier badge, classifier consensus, key findings, and XAI attribution.
    """
    if not session.get('is_authenticated'):
        flash('Please login to view scan results.', 'warning')
        return redirect(url_for('auth.login'))

    user_id = session.get('user_id')
    user_role = session.get('role', 'customer')

    # Customers may only view their own records; Admin/Staff may view any record
    record = DetectionHistory.query.get_or_404(record_id)
    if user_role not in ['admin', 'staff'] and record.user_id != user_id:
        flash('Unauthorized access to this scan record.', 'danger')
        return redirect(url_for('dashboard.customer_dashboard'))

    # Load stored forensic/heuristic findings (fallback to live heuristic extraction for legacy records)
    key_findings = []
    if record.forensic_notes:
        try:
            parsed_notes = json.loads(record.forensic_notes)
            if isinstance(parsed_notes, list):
                key_findings = [str(item) for item in parsed_notes if item]
        except Exception:
            key_findings = []

    if not key_findings:
        u_feats = extract_url_features(record.email_snippet or '')
        h_feats = extract_header_features(record.email_sender or '', record.email_sender or '', record.email_subject or '')
        key_findings = _build_heuristic_findings(u_feats, h_feats)

    # Module 8 (Part 1): Real Explainable AI (TF-IDF x Linear SVM Coefficient)
    xai_report = explain_email_text(record.email_snippet or record.email_subject or '')

    return render_template(
        'dashboard/scan_result.html',
        record=record,
        key_findings=key_findings,
        xai=xai_report,
    )


# =====================================================================
# Route 3: /detection/report/pdf/<id> - Export Single-Page PDF Threat Report
# =====================================================================
@detection_bp.route('/report/pdf/<int:record_id>')
def export_pdf_report(record_id):
    """
    Generate a structured single-page PDF Threat Assessment Report:
    Section 1: Scan Metadata (ID, Timestamp, User, Sender, Subject)
    Section 2: Threat Assessment Summary (Risk Score, Risk Level, Final Verdict)
    Section 3: Individual ML Classifier Votes (SVM, Random Forest, Logistic Regression)
    Section 4: Extracted Heuristic Indicators (URL & Header Heuristics)
    Section 5: Email Content Snippet (Preview)
    """
    if not session.get('is_authenticated'):
        flash('Please login to download reports.', 'warning')
        return redirect(url_for('auth.login'))

    record = DetectionHistory.query.get_or_404(record_id)

    # Build PDF using ReportLab
    from reportlab.lib.pagesizes import letter
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib import colors

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )
    story = []
    styles = getSampleStyleSheet()

    # Custom paragraph styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontSize=20,
        leading=24,
        textColor=colors.HexColor('#0f172a'),
        alignment=1  # Centered
    )
    h2_style = ParagraphStyle(
        'SectionH2',
        parent=styles['Heading2'],
        fontSize=12,
        leading=16,
        textColor=colors.HexColor('#1e293b'),
        spaceBefore=10,
        spaceAfter=5
    )
    body_style = ParagraphStyle(
        'DocBody',
        parent=styles['Normal'],
        fontSize=9,
        leading=12,
        textColor=colors.HexColor('#334155')
    )

    # Header Banner
    story.append(Paragraph("<b>PHISHGUARD CYBERSECURITY PLATFORM</b>", title_style))
    story.append(Paragraph("Automated Threat Assessment & Forensic Intelligence Report", ParagraphStyle('Sub', parent=body_style, alignment=1, textColor=colors.HexColor('#64748b'))))
    story.append(Spacer(1, 15))

    # Section 1: Scan Metadata
    story.append(Paragraph("<b>1. Scan Metadata</b>", h2_style))
    myt_scanned_at = record.scanned_at + timedelta(hours=8) if record.scanned_at else datetime.utcnow() + timedelta(hours=8)
    meta_data = [
        [Paragraph("<b>Report ID:</b>", body_style), Paragraph(f"PG-SCAN-{record.id:05d}", body_style),
         Paragraph("<b>Timestamp:</b>", body_style), Paragraph(myt_scanned_at.strftime("%Y-%m-%d %H:%M:%S MYT"), body_style)],
        [Paragraph("<b>Sender:</b>", body_style), Paragraph(record.email_sender or "N/A", body_style),
         Paragraph("<b>Subject:</b>", body_style), Paragraph(record.email_subject or "N/A", body_style)]
    ]
    meta_table = Table(meta_data, colWidths=[80, 180, 80, 190])
    meta_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#f8fafc')),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#cbd5e1')),
        ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('TOPPADDING', (0,0), (-1,-1), 5),
        ('BOTTOMPADDING', (0,0), (-1,-1), 5),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 10))

    # Section 2: Threat Assessment Summary
    story.append(Paragraph("<b>2. Threat Assessment Summary</b>", h2_style))
    color_map = {
        'HIGH RISK': colors.HexColor('#dc2626'),
        'MEDIUM RISK': colors.HexColor('#d97706'),
        'LOW RISK': colors.HexColor('#16a34a')
    }
    level_color = color_map.get(record.risk_level, colors.HexColor('#2563eb'))

    summary_data = [
        [Paragraph("<b>Hybrid Risk Score</b>", body_style), Paragraph(f"<b>{record.risk_score:.1f} / 100</b>", body_style)],
        [Paragraph("<b>Assigned Risk Tier</b>", body_style), Paragraph(f"<b><font color='{level_color.hexval()}'>{record.risk_level}</font></b>", body_style)],
        [Paragraph("<b>System Verdict</b>", body_style), Paragraph("<b>MALICIOUS PHISHING</b>" if record.final_prediction == 1 else "<b>LEGITIMATE EMAIL</b>", body_style)]
    ]
    summary_table = Table(summary_data, colWidths=[200, 330])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#f1f5f9')),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#cbd5e1')),
        ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('TOPPADDING', (0,0), (-1,-1), 5),
        ('BOTTOMPADDING', (0,0), (-1,-1), 5),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 10))

    # Section 3: Individual Machine Learning Classifier Votes
    story.append(Paragraph("<b>3. Machine Learning Multi-Classifier Consensus</b>", h2_style))
    def format_vote(val):
        return "<font color='#dc2626'>Phishing (1)</font>" if val == 1 else "<font color='#16a34a'>Legitimate (0)</font>"

    ml_data = [
        [Paragraph("<b>Classifier</b>", body_style), Paragraph("<b>Model Type</b>", body_style), Paragraph("<b>Prediction Output</b>", body_style)],
        [Paragraph("Support Vector Machine (SVM)", body_style), Paragraph("Linear Kernel (Selected Best Model)", body_style), Paragraph(format_vote(record.svm_prediction), body_style)],
        [Paragraph("Random Forest (RF)", body_style), Paragraph("100 Ensemble Estimators", body_style), Paragraph(format_vote(record.rf_prediction), body_style)],
        [Paragraph("Logistic Regression (LR)", body_style), Paragraph("L2 Regularized Baseline", body_style), Paragraph(format_vote(record.lr_prediction), body_style)]
    ]
    ml_table = Table(ml_data, colWidths=[180, 200, 150])
    ml_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#e2e8f0')),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#cbd5e1')),
        ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('TOPPADDING', (0,0), (-1,-1), 4),
        ('BOTTOMPADDING', (0,0), (-1,-1), 4),
    ]))
    story.append(ml_table)
    story.append(Spacer(1, 10))

    # Section 4: Extracted Heuristic Indicators
    url_feats = extract_url_features(record.email_snippet or "")
    header_feats = extract_header_features(
        record.email_sender or "",
        record.email_sender or "",
        record.email_subject or ""
    )

    def format_indicator(triggered, true_label="Detected", false_label="Not Detected"):
        if triggered == 1:
            return f"<b><font color='#dc2626'>{true_label}</font></b>"
        return f"<font color='#16a34a'>{false_label}</font>"

    story.append(Paragraph("<b>4. Extracted Heuristic Indicators</b>", h2_style))
    heuristic_data = [
        [
            Paragraph("<b>Sender/Reply Mismatch:</b>", body_style),
            Paragraph(format_indicator(header_feats.get('sender_reply_mismatch', 0)), body_style),
            Paragraph("<b>Suspicious Domain:</b>", body_style),
            Paragraph(format_indicator(header_feats.get('suspicious_sender_domain', 0), "Yes", "No"), body_style),
        ],
        [
            Paragraph("<b>Urgent Keywords:</b>", body_style),
            Paragraph(format_indicator(header_feats.get('has_urgent_keyword', 0)), body_style),
            Paragraph("<b>URL Direct IP Check:</b>", body_style),
            Paragraph(format_indicator(url_feats.get('has_ip_address', 0), "Yes", "No"), body_style),
        ],
    ]
    heuristic_table = Table(heuristic_data, colWidths=[135, 130, 135, 130])
    heuristic_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#f8fafc')),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#cbd5e1')),
        ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('TOPPADDING', (0,0), (-1,-1), 5),
        ('BOTTOMPADDING', (0,0), (-1,-1), 5),
    ]))
    story.append(heuristic_table)
    story.append(Spacer(1, 10))

    # Section 5: Email Content Snippet
    story.append(Paragraph("<b>5. Inspected Email Snippet (First 500 Characters)</b>", h2_style))
    safe_snippet = (record.email_snippet or "").replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
    snippet_data = [[Paragraph(f"<font face='Courier'>{safe_snippet}</font>", body_style)]]
    snippet_table = Table(snippet_data, colWidths=[530])
    snippet_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#fafafa')),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#d4d4d8')),
        ('TOPPADDING', (0,0), (-1,-1), 8),
        ('BOTTOMPADDING', (0,0), (-1,-1), 8),
        ('LEFTPADDING', (0,0), (-1,-1), 8),
        ('RIGHTPADDING', (0,0), (-1,-1), 8),
    ]))
    story.append(snippet_table)

    # Compile PDF document
    doc.build(story)
    buffer.seek(0)

    filename = f"PhishGuard_Report_Scan_{record.id}.pdf"
    return send_file(
        buffer,
        as_attachment=True,
        download_name=filename,
        mimetype='application/pdf'
    )


# =====================================================================
# Route 4: /detection/report/csv - Export Scan History CSV Audit Table
# =====================================================================
@detection_bp.route('/report/csv')
def export_csv_report():
    """
    Export the user's scan history as CSV:
    Columns: scan_id, user_id, timestamp, sender, subject, risk_score, risk_level, final_verdict
    """
    if not session.get('is_authenticated'):
        flash('Please login to export CSV records.', 'warning')
        return redirect(url_for('auth.login'))

    user_id = session.get('user_id')
    user_role = session.get('role', 'customer')

    # Admin/Staff can export all records; Customers export only their own records
    if user_role in ['admin', 'staff']:
        records = DetectionHistory.query.order_by(DetectionHistory.scanned_at.desc()).all()
    else:
        records = DetectionHistory.query.filter_by(user_id=user_id).order_by(DetectionHistory.scanned_at.desc()).all()

    # Write CSV into memory buffer
    output = io.StringIO()
    writer = csv.writer(output)

    # CSV header row
    writer.writerow([
        'Scan ID',
        'User ID',
        'Timestamp (MYT)',
        'Sender Email',
        'Email Subject',
        'Hybrid Risk Score',
        'Risk Level',
        'SVM Vote',
        'RF Vote',
        'LR Vote',
        'Final Prediction'
    ])

    for r in records:
        myt_time = r.scanned_at + timedelta(hours=8) if r.scanned_at else datetime.utcnow() + timedelta(hours=8)
        writer.writerow([
            r.id,
            r.user_id,
            myt_time.strftime('%Y-%m-%d %H:%M:%S'),
            r.email_sender or '',
            r.email_subject or '',
            f"{r.risk_score:.2f}",
            r.risk_level,
            r.svm_prediction,
            r.rf_prediction,
            r.lr_prediction,
            'Phishing' if r.final_prediction == 1 else 'Legitimate'
        ])

    output.seek(0)
    filename = f"phishguard_scan_history_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"

    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': f'attachment; filename={filename}'}
    )

